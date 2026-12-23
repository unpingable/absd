//! Bounded native disk installer (#143). Payload is trusted boot-media data;
//! CRC32 detects damage, not a malicious replacement of boot media.
//!
//! Two consent policies:
//! - blank (`install-consent=CRC32`): the QEMU pilot; the whole disk must read
//!   zero before anything is written;
//! - overwrite (`install-overwrite=TOKEN`, S2 of the Igner install plan): the
//!   installer makes a token over the disk identity, the first 2048 and
//!   last 33 sectors and the payload CRC. An attended install binds that token
//!   to the user's affirmative answer. The commit recomputes it on the
//!   re-identified disk immediately before the first write, then zeroes both
//!   install regions, flushes, and runs the same write order. Only the regions
//!   about to be erased are read; the unallocated span keeps its bytes.
use crate::gpt::{Crc32, crc32};

pub const ABSD_FIRST: u64 = 526_336;
pub const ABSD_END: u64 = ABSD_FIRST + 4_194_304;
pub const MIN_SECTORS: u64 = ABSD_END + TOKEN_TAIL;
/// Sectors at the head the token covers: protective MBR, primary GPT and
/// everything before the ESP.
pub const TOKEN_HEAD: u64 = 2048;
/// Sectors at the tail reserved for the backup GPT and covered by the token.
pub const TOKEN_TAIL: u64 = 33;
/// The payload is a Multiboot2 module, bounded by the install regions it may
/// describe (every 4 KiB run of LBA 0..ABSD_END plus the backup GPT) and
/// their record headers.
pub const MAX_RECORDS: u32 = (ABSD_END / 8 + 16) as u32;
pub const MAX_PAYLOAD: usize = HEADER + MIN_SECTORS as usize * 512 + MAX_RECORDS as usize * 16;
const HEADER: usize = 128;
const RUN: usize = 4096;

pub struct Device<'a> {
    /// Controller BDF, transport and port/namespace. Only the serial-less
    /// fallback uses this boot-local evidence in the token.
    pub route: [u8; 8],
    pub serial: &'a [u8],
    pub model: &'a [u8],
    pub sectors: u64,
    pub unique: bool,
    pub writable: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    Device,
    ContainmentLost,
    WriteUncertain,
    WriteTimedOut,
}

impl IoError {
    fn reason(self, fallback: &'static str) -> &'static str {
        match self {
            Self::Device | Self::WriteUncertain | Self::WriteTimedOut => fallback,
            Self::ContainmentLost => "containment-lost",
        }
    }
}

/// Reconcile the driver's result with the containment observation made after
/// it releases the port. Success for a mutating command means it submitted.
pub fn protected_completion<T>(
    result: Result<T, IoError>,
    live: Result<(), IoError>,
    mutating: bool,
) -> Result<T, IoError> {
    match (result, live) {
        (Ok(_), Err(_)) if mutating => Err(IoError::WriteUncertain),
        (_, Err(error)) if !mutating => Err(error),
        (result, _) => result,
    }
}

pub trait Disk {
    fn read(&mut self, lba: u64, bytes: &mut [u8]) -> Result<(), IoError>;
    fn write(&mut self, lba: u64, bytes: &[u8]) -> Result<(), IoError>;
    fn flush(&mut self) -> Result<(), IoError>;
}
/// The boot's consent word, parsed. No word is an inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Consent {
    None,
    /// `install-consent=`: CRC32 of the payload; whole-disk blank check.
    Blank(u32),
    /// `install-overwrite=`: the token the inspect boot printed.
    Overwrite(u32),
}

/// What the commit boot must establish before its first write and keep to
/// its last: one continuous link session on the selected port (a disk swapped
/// on the same port, a PhyRdy or connect change, or a reset ends it, and the
/// binding then refuses every command), and inside it a fresh IDENTIFY
/// matching serial, model and sector count. The kernel binding reads the
/// AHCI port; host tests script the answers.
pub trait Reidentify {
    // Host fixtures can use fixed samples to isolate the old-GPT input.
    fn consent_ticks(&self) -> [u64; 4] {
        [0; 4]
    }
    fn sample_ticks(&self) -> u64 {
        0
    }
    fn rtc(&self) -> i64 {
        0
    }
    fn identity_source(&mut self, _source: &'static str) {}
    /// Arm the session; false when the link is not established now.
    fn begin_session(&mut self) -> Result<bool, IoError>;
    fn same_disk(&mut self, device: &Device<'_>) -> Result<bool, IoError>;
    /// The armed session still holds.
    fn session_intact(&mut self) -> Result<bool, IoError>;
    /// Erase progress in sectors, at start, every [`PROGRESS_SECTORS`] and at the end
    /// (the operator's screen would otherwise stop for minutes).
    fn progress(&mut self, done: u64, total: u64);
}

/// Sectors between erase progress reports: 256 MiB.
pub const PROGRESS_SECTORS: u64 = 524_288;

/// A boot word's value as exactly eight lower-case hexadecimal digits (the
/// consent CRC, the overwrite token, the payload CRC). Anything else,
/// including either interactive boot marker, is `None`.
pub fn hex32(word: &[u8]) -> Option<u32> {
    if word.len() != 8 {
        return None;
    }
    let mut value = 0u32;
    for byte in word {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => return None,
        };
        value = (value << 4) | u32::from(digit);
    }
    Some(value)
}

/// The physical installer has no fallback storage path when containment
/// refused. Judge availability before interpreting any overwrite word.
pub fn protected_storage(unit_holding: bool, block_available: bool) -> Result<(), &'static str> {
    match (unit_holding, block_available) {
        (false, _) => Err("no-block-device: storage-binding-refused"),
        (true, false) => Err("no-block-device"),
        (true, true) => Ok(()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyboardProfile {
    Permissive,
    Strict,
}

/// Match the physical installer and the partition-backed console it installs.
/// Leave explicit keyboard drivers, diagnostics and the batch pilot alone.
pub fn keyboard_profile<'a>(mut words: impl Iterator<Item = &'a [u8]>) -> Option<KeyboardProfile> {
    let mode = words.next()?;
    let (mut contain, mut served, mut partition, mut disk) = (false, false, false, false);
    let mut profile = KeyboardProfile::Permissive;
    for word in words {
        match word {
            b"strict-isolation" => profile = KeyboardProfile::Strict,
            b"served" => served = true,
            b"ps2-keyboard" | b"usb-keyboard" if mode != b"native-install" => return None,
            _ => {
                contain |= word.starts_with(b"dma-contain=");
                partition |= word.starts_with(b"block-partition=");
                disk |= word.starts_with(b"ahci-write=") || word == b"dma-contain=storage";
            }
        }
    }
    ((mode == b"native-install" && contain)
        || (mode == b"durable=0" && served && partition && disk))
        .then_some(profile)
}

impl KeyboardProfile {
    /// Only absence of an isolation guarantee can select device trust.
    /// Ownership, mappings and completion checks still have to succeed.
    pub fn trusts(self, reason: &str) -> bool {
        self == Self::Permissive
            && matches!(
                reason,
                "xhci-containment-required"
                    | "xhci-vtd-trust-required"
                    | "shared-requester"
                    | "sibling-boot-display"
                    | "not-named"
                    | "xhci-not-named"
                    | "xhci-binding-refused"
                    | "peer-routing"
                    | "peers"
                    | "path"
                    | "port-type"
                    | "sibling-bridge"
                    | "sibling-extended-unreadable"
                    | "sibling-ivrs"
                    | "sibling-phantom-requester"
            )
    }
}

/// Direct DMA assumes the ordinary firmware handoff when there is no
/// remapper description (also true for missing or unreadable ACPI). Once
/// a unit has come up, losing it cannot authorize a different DMA path.
pub fn direct_keyboard(
    acpi: crate::bind_plan::Acpi,
    ivrs: crate::bind_plan::Ivrs,
    dmar: bool,
    ever_up: bool,
    amd_off: bool,
) -> bool {
    use crate::bind_plan::{Acpi, Ivrs};
    !ever_up
        && !dmar
        && match ivrs {
            Ivrs::Absent => true,
            Ivrs::Valid => acpi == Acpi::Read && amd_off,
            Ivrs::Invalid => false,
        }
}

/// A trusted alias belongs to its registering xHCI from discovery on.
/// Only that keyboard can take it, regardless of driver startup order.
pub fn keyboard_conflict(
    keyboard: Option<u16>,
    requester: u16,
    mut reservations: impl Iterator<Item = (u16, u16)>,
) -> bool {
    reservations.any(|(owner, id)| id == requester && keyboard != Some(owner))
}

/// Strict admission, also tried first in the default profile.
pub fn protected_keyboard(enforcing: bool, vtd: bool) -> Result<(), &'static str> {
    if !enforcing {
        Err("xhci-containment-required")
    } else if vtd {
        Err("xhci-vtd-trust-required")
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct ConsoleInput {
    /// A translated keystroke arrived after the port 1 handshake.
    pub ps2: bool,
    /// The xHCI driver's HID keyboard is running.
    pub usb: bool,
    pub serial: bool,
}

impl ConsoleInput {
    /// USB legacy firmware can emulate reset, BAT, MF2 ID and scanning ACK.
    /// Only text from the PS/2 translator after draining typeahead counts.
    pub fn confirm_ps2(&mut self, listening: bool, source: crate::console_input::Source) -> bool {
        let first = listening && !self.ps2 && source == crate::console_input::Source::Keyboard;
        self.ps2 |= first;
        first
    }

    pub fn available(self) -> bool {
        self.ps2 || self.usb || self.serial
    }
}

/// The installer's preflight result and containment lifecycle. Once either
/// the unit or an established path is lost, this boot cannot commit.
pub struct ProtectedPosture {
    preflight: Result<(), &'static str>,
    holding: bool,
    lost: bool,
}

impl ProtectedPosture {
    pub fn new(preflight: Result<(), &'static str>, holding: bool) -> Self {
        Self {
            preflight,
            holding,
            lost: false,
        }
    }

    pub fn set_preflight(&mut self, preflight: Result<(), &'static str>) {
        self.preflight = preflight;
    }

    /// Returns true on the first loss. Observe the exact path once the
    /// installer establishes it. Pass None after deliberately closing it
    /// or if the installer had no protected path to begin with.
    pub fn observe(&mut self, holding: bool, path_holding: Option<bool>) -> bool {
        let lost_now = (self.holding && !holding) || path_holding == Some(false);
        self.holding = holding;
        let first_loss = lost_now && !self.lost;
        self.lost |= lost_now;
        first_loss
    }

    /// An established path must still hold at submission, including the
    /// exact controller and domain it was prepared on. Report the alarm
    /// once, even when a later observation appears healthy.
    pub fn check_submission(
        &mut self,
        holding: bool,
        exact_path_holding: bool,
        on_loss: impl FnOnce(),
    ) -> Result<(), IoError> {
        if self.observe(holding, Some(holding && exact_path_holding)) {
            on_loss();
        }
        if self.lost {
            return Err(IoError::ContainmentLost);
        }
        Ok(())
    }

    /// [`check_submission`](Self::check_submission) for a driver that also
    /// keeps a device session. A broken session (a command that timed out or
    /// a controller that stopped answering) is a device failure, not lost
    /// containment: only a lost unit or path is reported as containment loss.
    pub fn check_session(
        &mut self,
        holding: bool,
        exact_path_holding: bool,
        session_intact: bool,
        on_loss: impl FnOnce(),
    ) -> Result<(), IoError> {
        self.check_submission(holding, exact_path_holding, on_loss)?;
        if session_intact {
            Ok(())
        } else {
            Err(IoError::Device)
        }
    }

    pub fn eligibility(&self) -> Result<(), &'static str> {
        if self.lost {
            return Err("containment-lost");
        }
        self.preflight
    }

    pub fn qualification_refusal(&self) -> Option<&'static str> {
        if self.lost {
            return Some("containment-lost");
        }
        (!self.holding).then_some("containment-unavailable")
    }
}

/// The append-only installer editor fits after "install> " on a
/// minimum-width (40 column) framebuffer.
#[derive(Default)]
pub struct ConsoleLine {
    bytes: [u8; 31],
    len: usize,
    invalid: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Echo {
    None,
    Byte(u8),
    Erase,
}

impl ConsoleLine {
    pub fn invalidate(&mut self) {
        self.invalid = true;
    }

    pub fn visible(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn command(&self) -> Option<&[u8]> {
        (!self.invalid).then(|| self.visible())
    }

    pub fn edit(&mut self, byte: u8) -> Echo {
        if self.invalid {
            return Echo::None;
        }
        match byte {
            0x08 | 0x7f if self.len == 0 => Echo::None,
            0x08 | 0x7f => {
                self.len -= 1;
                Echo::Erase
            }
            b' '..=b'~' if self.len < self.bytes.len() => {
                self.bytes[self.len] = byte;
                self.len += 1;
                Echo::Byte(byte)
            }
            // An invalid or truncated input must never turn into consent.
            _ => {
                self.invalidate();
                Echo::None
            }
        }
    }
}

/// Only an exact affirmative answer to an outstanding offer grants the
/// prepared token. The engine recomputes it in its re-identified session.
pub fn console_consent(line: &[u8], pending: Option<u32>) -> Result<Consent, &'static str> {
    let token = pending.ok_or("target-not-ready")?;
    if line != b"yes" {
        return Err("confirmation");
    }
    Ok(Consent::Overwrite(token))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Installed,
    Refused(&'static str),
    Incomplete(&'static str),
    /// A submitted command may have modified the disk without confirmation.
    Uncertain(WriteUncertainty),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteUncertainty {
    pub step: &'static str,
    pub timed_out: bool,
}

impl WriteUncertainty {
    /// Shared by the initial failure, why, and written. The sink sends
    /// the same explanation to the screen and serial.
    pub fn explain(self, mut out: impl core::fmt::Write) -> core::fmt::Result {
        let action = match self.step {
            "erase" | "erase-flush" => "while erasing the disk",
            _ => "while writing ABSD to the disk",
        };
        let cause = if self.timed_out {
            "The disk did not answer in time"
        } else {
            "The installer could not confirm a disk write"
        };
        writeln!(out, "{cause} {action}.")?;
        writeln!(
            out,
            "Some parts of the disk may have changed. It is safe to list disks here. Restart the installer to erase the same disk and start over."
        )
    }
}

pub fn describe_erase(mut out: impl core::fmt::Write, sectors: u64) -> core::fmt::Result {
    let tenths_gb = (ABSD_END * 512 + 50_000_000) / 100_000_000;
    writeln!(
        out,
        "All files and operating systems on this disk will be lost or become unreachable."
    )?;
    writeln!(
        out,
        "ABSD will erase about {}.{} GB at the start and a small area at the end, then install ABSD.",
        tenths_gb / 10,
        tenths_gb % 10,
    )?;
    if sectors > MIN_SECTORS {
        writeln!(
            out,
            "ABSD does not write to the space between those areas. Reaching old files there requires recovery tools."
        )?;
    }
    writeln!(
        out,
        "Check that your firmware can boot from this disk. If unsure, stop here."
    )?;
    writeln!(
        out,
        "Back up any files you want to keep. ABSD will only write to the selected disk."
    )
}

impl Outcome {
    pub fn status(&self) -> u32 {
        match self {
            Self::Installed => 0,
            Self::Refused(_) => 2,
            Self::Incomplete(_) | Self::Uncertain(_) => 3,
        }
    }
}

#[path = "native_layout.rs"]
mod layout;
#[path = "native_setup.rs"]
mod setup;
pub use setup::{PASSWORD_INTERRUPTED, PasswordEntry, Setup, password_salt};

/// The hybrid ISO starts its descriptor sequence at byte 32768, even
/// when written to a larger disk. Check on inventory AND on both token reads.
pub const ISO_LBA: u64 = 64;
pub fn installer_media(sector: &[u8]) -> bool {
    sector.get(1..6) == Some(b"CD001")
}

pub fn portable(payload: &[u8]) -> bool {
    payload.starts_with(b"ABSDINS2")
}

fn write_failure(error: IoError, step: &'static str) -> Outcome {
    match error {
        IoError::WriteUncertain | IoError::WriteTimedOut => Outcome::Uncertain(WriteUncertainty {
            step,
            timed_out: error == IoError::WriteTimedOut,
        }),
        _ => Outcome::Incomplete(error.reason(step)),
    }
}
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn unpad(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len())]
}
fn records(payload: &[u8]) -> impl Iterator<Item = (u64, &[u8])> {
    let mut at = HEADER;
    core::iter::from_fn(move || {
        if at == payload.len() {
            return None;
        }
        let lba = u64_at(payload, at);
        let length = u32_at(payload, at + 8) as usize;
        let data = &payload[at + 16..at + 16 + length];
        at += 16 + length;
        Some((lba, data))
    })
}
/// The first sparse record, if BIOS capable, begins with a boot
/// template and the diskboot sector. Verify both GRUB block pointers
/// before trusting the extent. No payload offsets index this slice.
fn bios_end(payload: &[u8]) -> Result<Option<u64>, &'static str> {
    let Some(header) = payload.get(HEADER..HEADER + 16) else {
        return Ok(None);
    };
    if u64_at(header, 0) != 34 {
        return Ok(None);
    }
    let run = payload
        .get(HEADER + 16..HEADER + 16 + 1024)
        .ok_or("bios-loader-template")?;
    let count = u16::from_le_bytes([run[1020], run[1021]]);
    (u32_at(header, 8) >= 1024
        && run[0] == 0xeb
        && u64_at(run, 92) == 35
        && run[100] == 0xff
        && run[0x66..0x68] == [0x90; 2]
        && run[510..512] == [0x55, 0xaa]
        // diskboot walks the list backwards from the sector end.
        && run[1000..1012] == [0; 12]
        && u64_at(run, 1012) == 36
        && run[1022..] == [0x20, 8]
        && count > 0
        && count <= 2048 - 36)
        .then_some(Some(36 + u64::from(count)))
        .ok_or("bios-loader-template")
}

pub fn require_bios_loader(payload: &[u8]) -> Result<(), &'static str> {
    bios_end(payload)?.map(|_| ()).ok_or("uefi64-required")
}

fn validate(payload: &[u8], device: &Device<'_>) -> Result<setup::Slots, &'static str> {
    if payload.len() < HEADER
        || payload.len() > MAX_PAYLOAD
        || (!portable(payload) && &payload[..8] != b"ABSDINS1")
    {
        return Err("payload-header");
    }
    let generic = portable(payload);
    let patch = u64_at(payload, 8);
    let mut patched = false;
    let mut bindings = 0;
    let loader = u64_at(payload, 20);
    let mut searched = false;
    let mut fat_copies = 0;
    let mut state = false;
    let mut slots = setup::Slots::default();
    if generic {
        if device.sectors < MIN_SECTORS {
            return Err("disk-too-small");
        }
        if !device.unique
            || !device.writable
            || identity_issue(device.serial, device.model, device.sectors).is_some()
            || payload[28..HEADER].iter().any(|b| *b != 0)
        {
            return Err("disk-identity");
        }
    } else if !device.unique
        || !device.writable
        || device.sectors < MIN_SECTORS
        || device.sectors > (512u64 << 30) / 512
        || device.sectors != u64_at(payload, 8)
        || device.serial.is_empty()
        || device.serial != unpad(&payload[20..40])
        || device.model != unpad(&payload[40..80])
        || payload[80..HEADER].iter().any(|b| *b != 0)
    {
        return Err("disk-identity");
    }
    let count = u32_at(payload, 16);
    if count == 0 || count > MAX_RECORDS {
        return Err("record-count");
    }
    let mut at = HEADER;
    let bios = if generic { bios_end(payload)? } else { None };
    let mut end = 0;
    for _ in 0..count {
        if payload.len() - at < 16 {
            return Err("record-header");
        }
        let lba = u64_at(payload, at);
        let length = u32_at(payload, at + 8) as usize;
        if length == 0
            || length > RUN
            || !length.is_multiple_of(512)
            || u32_at(payload, at + 12) != 0
            || length > payload.len() - at - 16
        {
            return Err("record-length");
        }
        let Some(next) = lba.checked_add((length / 512) as u64) else {
            return Err("record-range");
        };
        // Boot metadata, ESP, the state partition (a served image, S3) and
        // the backup GPT; never the unallocated span. The first 34 sectors
        // commit last.
        if lba < end
            || next > device.sectors
            || !(next <= ABSD_END || lba >= device.sectors - 33)
            || (lba < 34 && next > 34)
        {
            return Err("record-range");
        }
        if generic {
            if lba < 2048 {
                // One contiguous extent in the gap. It never supplies
                // a GPT entry, an MBR partition table or a setup slot.
                if lba != end.max(34) || bios.is_none_or(|limit| next > limit) {
                    return Err("record-range");
                }
            } else if end < 2048 && bios.is_some_and(|limit| end != limit) {
                return Err("bios-loader-truncated");
            }
            if next > ABSD_END || (lba < ABSD_FIRST && next > ABSD_FIRST) {
                return Err("record-range");
            }
            state |= lba >= ABSD_FIRST;
            if lba >= ABSD_FIRST {
                slots.observe(lba, &payload[at + 16..][..length])?;
            }
            let run = &payload[at + 16..][..length];
            for sector in [2048, 2054] {
                if (lba..next).contains(&sector) {
                    let boot = &run[((sector - lba) * 512) as usize..][..512];
                    if boot[50..52] != [6, 0]
                        || boot[66..71] != [0x29, 0, 0, 0, 0]
                        || boot[510..] != [0x55, 0xaa]
                    {
                        return Err("fat-serial-placeholder");
                    }
                    fat_copies += 1;
                }
            }
            if lba < ABSD_FIRST && (lba * 512..next * 512).contains(&loader) {
                let pos = (loader - lba * 512) as usize;
                let prefix = b"search --no-floppy --fs-uuid --set=root ";
                if loader < 2055 * 512
                    || !run[..pos].ends_with(prefix)
                    || !run[pos..].starts_with(b"0000-0000")
                {
                    return Err("loader-placeholder");
                }
                searched = true;
            }
            // Count templates only in the ESP. The kernel ELF itself
            // contains option names, so a bare prefix is not a placeholder.
            if lba < ABSD_FIRST {
                bindings += run.windows(115).filter(|w| binding_template(w)).count();
            }
            if lba < ABSD_FIRST && (lba * 512..next * 512).contains(&patch) {
                let pos = (patch - lba * 512) as usize;
                if patch < 2055 * 512
                    || pos < 16
                    || run.get(pos - 16..pos) != Some(b"block-partition=")
                    || run.get(pos..pos + 36) != Some(&crate::gpt::Guid::ZERO.text())
                    || !run.get(pos + 36..pos + 151).is_some_and(binding_template)
                    || !(run[pos + 151..].starts_with(b"\n")
                        || run[pos + 151..].starts_with(PROBE_TEMPLATE))
                {
                    return Err("root-placeholder");
                }
                patched = true;
            }
        }
        end = next;
        at += 16 + length;
    }
    if generic && !(bindings == 1 && patched && searched && fat_copies == 2 && state) {
        return Err("missing-install-region");
    }
    if at != payload.len() {
        return Err("payload-trailing");
    }
    slots.required()?;
    Ok(slots)
}

const PROBE_TEMPLATE: &[u8] = b" root-probe=--:--.-\n";

fn binding_template(w: &[u8]) -> bool {
    w.starts_with(b" root-bind=v1.")
        && w[14..50] == crate::gpt::Guid::ZERO.text()
        && w[50] == b'.'
        && w[51..].iter().all(|&b| b == b'0')
}

pub fn needs_setup(payload: &[u8], device: &Device<'_>) -> Result<bool, &'static str> {
    validate(payload, device)?.required()
}

/// The serial in the payload header, if the header is well formed; for the
/// boot binding (`ahci-write=` must name it), not a validation.
pub fn payload_serial(payload: &[u8]) -> Option<&[u8]> {
    if payload.len() < HEADER || &payload[..8] != b"ABSDINS1" {
        return None;
    }
    Some(unpad(&payload[20..40])).filter(|serial| !serial.is_empty())
}

fn padded<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let len = bytes.len().min(N);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

/// The overwrite token: CRC32 over `ABSDTOK1`, the serial (20 bytes, zero
/// padded), the model (40 bytes, zero padded), the sector count (u64 LE),
/// LBA 0..2048, LBA N-33..N and the payload CRC32 (u32 LE). It binds consent
/// to this disk as it is now; like the payload CRC it detects mistakes, not
/// an adversary. The payload must validate against `device` first.
pub fn token(
    disk: &mut impl Disk,
    payload: &[u8],
    device: &Device<'_>,
) -> Result<u32, &'static str> {
    token_with_buffer(disk, payload, device, &mut [0; RUN])
}

pub fn token_with_buffer(
    disk: &mut impl Disk,
    payload: &[u8],
    device: &Device<'_>,
    buffer: &mut [u8; RUN],
) -> Result<u32, &'static str> {
    checked_token(disk, payload, device, buffer).map(|t| t.0)
}

// Keep the previous name from the exact read covered by consent.
fn checked_token(
    disk: &mut impl Disk,
    payload: &[u8],
    device: &Device<'_>,
    buffer: &mut [u8; RUN],
) -> Result<(u32, [u8; 16], u32), &'static str> {
    let mut old = [0; 16];
    validate(payload, device)?;
    let mut crc = Crc32::new();
    crc.update(b"ABSDTOK1");
    if device.serial.is_empty() {
        crc.update(b"path");
        crc.update(&device.route);
    }
    crc.update(&padded::<20>(device.serial));
    crc.update(&padded::<40>(device.model));
    crc.update(&device.sectors.to_le_bytes());
    for (first, end) in [
        (0, TOKEN_HEAD),
        (device.sectors - TOKEN_TAIL, device.sectors),
    ] {
        let mut lba = first;
        while lba < end {
            let sectors = (end - lba).min((RUN / 512) as u64) as usize;
            let bytes = &mut buffer[..sectors * 512];
            disk.read(lba, bytes)
                .map_err(|error| error.reason("token-read"))?;
            if lba == 0 && &bytes[512..520] == b"EFI PART" {
                old.copy_from_slice(&bytes[568..584]);
            }
            if portable(payload) && lba == ISO_LBA && installer_media(bytes) {
                return Err("installer-media");
            }
            crc.update(bytes);
            lba += sectors as u64;
        }
    }
    let payload_crc = crc32(payload);
    crc.update(&payload_crc.to_le_bytes());
    Ok((crc.finish(), old, payload_crc))
}

pub fn install_with_setup(
    disk: &mut (impl Disk + Reidentify),
    payload: &[u8],
    device: Device<'_>,
    consent: Consent,
    setup: &Setup,
    loader: Option<crate::survey_facts::PortableLoader>,
    draw: impl FnMut() -> Option<u64>,
) -> Outcome {
    install_with_buffers(
        disk,
        payload,
        device,
        consent,
        setup,
        loader,
        draw,
        &mut [[0; RUN]; 2],
    )
}

/// The token, erase and readback phases reuse one run. The other holds
/// the expected personalized bytes while verifying the readback.
#[allow(clippy::too_many_arguments)]
pub fn install_with_buffers(
    disk: &mut (impl Disk + Reidentify),
    payload: &[u8],
    device: Device<'_>,
    consent: Consent,
    setup: &Setup,
    loader: Option<crate::survey_facts::PortableLoader>,
    draw: impl FnMut() -> Option<u64>,
    [buffer, scratch]: &mut [[u8; RUN]; 2],
) -> Outcome {
    use crate::survey_facts::PortableLoader;
    let bios = loader == Some(PortableLoader::Bios);
    if portable(payload) {
        if loader.is_none() {
            return Outcome::Refused("uefi64-required");
        }
        if bios && let Err(reason) = require_bios_loader(payload) {
            return Outcome::Refused(reason);
        }
    }
    match consent {
        Consent::None => return Outcome::Refused("consent"),
        Consent::Blank(_) if portable(payload) => return Outcome::Refused("consent"),
        Consent::Blank(crc) => {
            if crc32(payload) != crc {
                return Outcome::Refused("payload-crc");
            }
            if let Err(reason) = validate(payload, &device) {
                return Outcome::Refused(reason);
            }
            let mut lba = 0;
            // Full-disk preflight: a blank head never implies an unused disk.
            while lba < device.sectors {
                let sectors = (device.sectors - lba).min(8) as usize;
                let bytes = &mut buffer[..sectors * 512];
                if let Err(error) = disk.read(lba, bytes) {
                    return Outcome::Refused(error.reason("preflight-read"));
                }
                if bytes.iter().any(|b| *b != 0) {
                    return Outcome::Refused("not-blank");
                }
                lba += sectors as u64;
            }
        }
        Consent::Overwrite(expected) => {
            let fields = match validate(payload, &device)
                .and_then(|slots| setup::Personalization::new(slots, setup))
            {
                Ok(fields) => fields,
                Err(reason) => return Outcome::Refused(reason),
            };
            let before_session = disk.sample_ticks();
            // Immediately before the first write, inside one link session:
            // the same disk, then the same bytes the owner's token was
            // computed over, then the session still unbroken.
            if let Err(reason) = require(disk.begin_session(), "link-session") {
                return Outcome::Refused(reason);
            }
            let before_identify = disk.sample_ticks();
            if let Err(reason) = require(disk.same_disk(&device), "reidentify") {
                return Outcome::Refused(reason);
            }
            let after_identify = disk.sample_ticks();
            let (old, crc) = match checked_token(disk, payload, &device, buffer) {
                Ok((found, old, crc)) if found == expected => (old, crc),
                Ok(_) => return Outcome::Refused("token"),
                Err(reason) => return Outcome::Refused(reason),
            };
            let layout = if portable(payload) {
                let random = layout::random_words(draw)
                    .and_then(|words| layout::Layout::new(&device, payload, words, bios).ok());
                if let Some(layout) = random {
                    disk.identity_source("rdrand");
                    Some(layout)
                } else {
                    let [a, b, c, d] = disk.consent_ticks();
                    let words = layout::mixed_words(
                        &device,
                        old,
                        crc,
                        [a, b, c, d, before_session, before_identify, after_identify],
                        disk.rtc(),
                    );
                    disk.identity_source("tsc-device-hash");
                    match layout::Layout::new(&device, payload, words, bios) {
                        Ok(layout) => Some(layout),
                        Err(reason) => return Outcome::Refused(reason),
                    }
                }
            } else {
                None
            };
            if let Err(reason) = require(disk.session_intact(), "link-changed") {
                return Outcome::Refused(reason);
            }
            // Erase both install regions so sparse records over old bytes
            // leave nothing stale (old FAT sectors, old state). LBA 0 goes
            // first: the old install stops being bootable before anything new
            // is written.
            buffer.fill(0);
            let total = MIN_SECTORS;
            let mut done = 0;
            disk.progress(0, total);
            for (first, end) in [(0, ABSD_END), (device.sectors - TOKEN_TAIL, device.sectors)] {
                let mut lba = first;
                while lba < end {
                    let sectors = (end - lba).min((RUN / 512) as u64) as usize;
                    if let Err(error) = disk.write(lba, &buffer[..sectors * 512]) {
                        // ContainmentLost from write means CI was never
                        // set for that command. Device errors can be ambiguous.
                        return if done == 0 && error == IoError::ContainmentLost {
                            Outcome::Refused("containment-lost")
                        } else {
                            write_failure(error, "erase")
                        };
                    }
                    lba += sectors as u64;
                    done += sectors as u64;
                    if done.is_multiple_of(PROGRESS_SECTORS) || done == total {
                        disk.progress(done, total);
                    }
                }
            }
            if let Err(error) = disk.flush() {
                return write_failure(error, "erase-flush");
            }
            if let Err(reason) = require(disk.session_intact(), "link-changed") {
                return Outcome::Incomplete(reason);
            }
            let outcome = if let Some(layout) = layout {
                layout.commit(disk, payload, &fields, buffer, scratch)
            } else {
                commit(disk, payload, buffer)
            };
            if outcome == Outcome::Installed
                && let Err(reason) = require(disk.session_intact(), "link-changed")
            {
                return Outcome::Incomplete(reason);
            }
            return outcome;
        }
    }
    commit(disk, payload, buffer)
}

fn require(result: Result<bool, IoError>, fallback: &'static str) -> Result<(), &'static str> {
    match result {
        Ok(true) => Ok(()),
        Ok(false) => Err(fallback),
        Err(error) => Err(error.reason(fallback)),
    }
}

/// The write order both policies share. The boot commit (primary GPT, then
/// MBR) follows flushed, verified ESP, state and backup GPT. No retry or
/// success is inferred from partial completion.
fn commit(disk: &mut impl Disk, payload: &[u8], buffer: &mut [u8; RUN]) -> Outcome {
    for primary in [false, true] {
        for (lba, data) in records(payload).filter(|(lba, _)| (*lba < 34) == primary) {
            // A sparse record can include both LBA 0 and primary GPT sectors.
            // Defer only the MBR sector, preserving the remaining record bytes.
            let (lba, data) = if lba == 0 {
                (1, &data[512..])
            } else {
                (lba, data)
            };
            if !data.is_empty()
                && let Err(error) = disk.write(lba, data)
            {
                return write_failure(error, "write");
            }
        }
        if primary
            && let Some((_, data)) = records(payload).find(|(lba, _)| *lba == 0)
            && let Err(error) = disk.write(0, &data[..512])
        {
            return write_failure(error, "write");
        }
        if let Err(error) = disk.flush() {
            return write_failure(error, "flush");
        }
        for (lba, data) in records(payload).filter(|(lba, _)| (*lba < 34) == primary) {
            let bytes = &mut buffer[..data.len()];
            if let Err(error) = disk.read(lba, bytes) {
                return Outcome::Incomplete(error.reason("readback"));
            }
            if bytes != data {
                return Outcome::Incomplete("readback");
            }
        }
    }
    Outcome::Installed
}
pub mod storage;

#[cfg(test)]
mod console_tests {
    use super::*;

    #[test]
    fn prepared_boot_token_loses_only_the_storage_domain() {
        let mut posture = ProtectedPosture::new(Ok(()), true);
        assert_eq!(posture.eligibility(), Ok(()));
        assert!(posture.observe(true, Some(false)));
        assert_eq!(posture.eligibility(), Err("containment-lost"));
        assert_eq!(posture.qualification_refusal(), Some("containment-lost"));
        assert!(!posture.observe(true, Some(false)));
        assert!(!posture.observe(true, Some(true)));
        assert_eq!(
            console_consent(b"yes", posture.eligibility().ok().map(|()| 12345)),
            Err("target-not-ready")
        );
    }

    // R21 (UAT #375): a direct-binding NVMe write that timed out broke the
    // device session; the installer then reported INSTALL CONTAINMENT LOST
    // and withdrew eligibility as containment-lost.
    #[test]
    fn broken_device_session_is_a_device_failure_not_containment_loss() {
        let mut posture = ProtectedPosture::new(Err("device-isolation-unavailable"), false);
        let mut alarms = 0;
        assert_eq!(
            posture.check_session(true, true, true, || alarms += 1),
            Ok(())
        );
        assert_eq!(
            posture.check_session(true, true, false, || alarms += 1),
            Err(IoError::Device)
        );
        assert_eq!(alarms, 0);
        assert_ne!(posture.qualification_refusal(), Some("containment-lost"));
        assert_eq!(posture.eligibility(), Err("device-isolation-unavailable"));
        // A lost path still is containment loss, reported once.
        assert_eq!(
            posture.check_session(true, false, false, || alarms += 1),
            Err(IoError::ContainmentLost)
        );
        assert_eq!(
            posture.check_session(true, true, true, || alarms += 1),
            Err(IoError::ContainmentLost)
        );
        assert_eq!(alarms, 1);
        assert_eq!(posture.eligibility(), Err("containment-lost"));
    }

    #[test]
    fn deliberate_close_is_distinct_from_unit_loss() {
        let mut posture = ProtectedPosture::new(Ok(()), true);
        assert!(!posture.observe(true, None));
        assert_eq!(posture.eligibility(), Ok(()));
        assert!(posture.observe(false, None));
        assert_eq!(posture.eligibility(), Err("containment-lost"));
        assert_eq!(posture.qualification_refusal(), Some("containment-lost"));
    }

    #[test]
    fn storage_refusal_takes_precedence_over_the_menu_placeholder() {
        assert_eq!(
            protected_storage(false, false),
            Err("no-block-device: storage-binding-refused")
        );
        assert_eq!(protected_storage(true, false), Err("no-block-device"));
        assert_eq!(protected_storage(true, true), Ok(()));
    }

    #[test]
    fn protected_usb_requires_enforcement_and_vtd_still_requires_device_trust() {
        assert_eq!(
            protected_keyboard(false, true),
            Err("xhci-containment-required")
        );
        assert_eq!(protected_keyboard(true, false), Ok(()));
        assert_eq!(
            protected_keyboard(false, false),
            Err("xhci-containment-required")
        );
        assert_eq!(
            protected_keyboard(true, true),
            Err("xhci-vtd-trust-required")
        );
    }

    #[test]
    fn console_is_ready_when_at_least_one_input_path_is_available() {
        let absent = ConsoleInput {
            ps2: false,
            usb: false,
            serial: false,
        };
        assert!(!absent.available());
        assert!(
            ConsoleInput {
                usb: true,
                ..absent
            }
            .available()
        );
        assert!(
            ConsoleInput {
                ps2: true,
                ..absent
            }
            .available()
        );
        assert!(
            ConsoleInput {
                serial: true,
                ..absent
            }
            .available()
        );
    }

    #[test]
    fn interactive_install_requires_an_offer_and_exact_yes() {
        assert_eq!(
            console_consent(b"yes", Some(0x12345678)),
            Ok(Consent::Overwrite(0x12345678))
        );
        assert_eq!(console_consent(b"yes", None), Err("target-not-ready"));
        for invalid in [
            b"no".as_slice(),
            b"YES",
            b"yes ",
            b"yes yes",
            b"install 12345678",
        ] {
            assert_eq!(
                console_consent(invalid, Some(0x12345678)),
                Err("confirmation")
            );
        }
    }

    #[test]
    fn erase_cannot_recover_a_truncated_or_invalid_confirmation() {
        let mut line = ConsoleLine::default();
        for &byte in b"yes" {
            line.edit(byte);
        }
        line.invalidate();
        assert_eq!(line.edit(0x08), Echo::None);
        assert_eq!(line.visible(), b"yes");
        assert_eq!(line.command(), None);
        let mut line = ConsoleLine::default();
        for &byte in b"yes\t" {
            line.edit(byte);
        }
        assert_eq!(line.command(), None);
        let mut line = ConsoleLine::default();
        for _ in 0..32 {
            line.edit(b'y');
        }
        assert_eq!(line.edit(0x7f), Echo::None);
        assert_eq!(line.command(), None);
    }

    #[test]
    fn installer_uncertainty_cannot_select_success_exit() {
        for step in ["write", "flush"] {
            let outcome = write_failure(IoError::WriteUncertain, step);
            let status = outcome.status();
            assert_eq!(status, 3);
            assert!(!crate::serial_tx::exit_plan(status, false).power_off);
        }
    }
}

#[cfg(test)]
mod compatibility_tests {
    use super::*;
    use crate::console_input::Source;

    fn profile(line: &str) -> Option<KeyboardProfile> {
        keyboard_profile(line.split_ascii_whitespace().map(str::as_bytes))
    }

    #[test]
    fn installer_and_installed_console_default_to_device_trust() {
        let install = "native-install dma-contain=storage halt-on-exit install-payload=12345678 install-overwrite=GUIDED";
        let installed =
            "durable=0 net fsd served dma-contain=storage halt-on-exit block-partition=uuid";
        for line in [install, installed] {
            assert_eq!(profile(line), Some(KeyboardProfile::Permissive));
            let mut strict = std::string::String::from(line);
            strict.push_str(" strict-isolation");
            assert_eq!(profile(&strict), Some(KeyboardProfile::Strict));
        }
        for line in [
            "shell",
            "durable=0 net fsd served",
            "native-install ahci-write=SSD",
            "durable=0 served block-partition=uuid ahci-write=SSD ps2-keyboard",
        ] {
            assert_eq!(profile(line), None);
        }
    }

    #[test]
    fn weaker_guarantee_keeps_input_but_never_repairs_a_failed_stop() {
        for reason in [
            "xhci-containment-required",
            "shared-requester",
            "sibling-boot-display",
            "xhci-vtd-trust-required",
            "not-named",
            "xhci-not-named",
            "xhci-binding-refused",
            "peer-routing",
            "peers",
            "path",
            "port-type",
            "sibling-bridge",
            "sibling-extended-unreadable",
            "sibling-ivrs",
            "sibling-phantom-requester",
        ] {
            assert!(KeyboardProfile::Permissive.trusts(reason), "{reason}");
            assert!(!KeyboardProfile::Strict.trusts(reason));
        }
        for reason in [
            "unit-failed",
            "sibling-invalidation",
            "sibling-stop-unconfirmed",
            "xhci-probe-not-blocked",
            "xhci-vtd-unplanned",
            "xhci-bus-master-active",
            "xhci-startup-failed",
        ] {
            assert!(!KeyboardProfile::Permissive.trusts(reason));
        }
    }

    #[test]
    fn direct_input_needs_an_absent_or_verified_off_remapper() {
        use crate::bind_plan::{Acpi, Ivrs};
        for acpi in [Acpi::Read, Acpi::NoRsdp, Acpi::Refused] {
            assert!(direct_keyboard(acpi, Ivrs::Absent, false, false, false));
            assert!(!direct_keyboard(acpi, Ivrs::Absent, true, false, false));
            assert!(!direct_keyboard(acpi, Ivrs::Absent, false, true, false));
        }
        assert!(direct_keyboard(Acpi::Read, Ivrs::Valid, false, false, true));
        assert!(!direct_keyboard(
            Acpi::Read,
            Ivrs::Valid,
            false,
            false,
            false
        ));
        assert!(!direct_keyboard(Acpi::Read, Ivrs::Valid, false, true, true));
        assert!(!direct_keyboard(
            Acpi::Read,
            Ivrs::Invalid,
            false,
            false,
            true
        ));
    }

    #[test]
    fn a_trusted_alias_reserves_its_requester_even_before_take() {
        let reserved = [(0x41, 0x40), (0x51, 0x50)];
        assert!(keyboard_conflict(None, 0x40, reserved.into_iter()));
        assert!(keyboard_conflict(Some(0x51), 0x40, reserved.into_iter()));
        assert!(!keyboard_conflict(Some(0x41), 0x40, reserved.into_iter()));
        assert!(!keyboard_conflict(None, 0x60, reserved.into_iter()));
    }

    #[test]
    fn handshake_and_other_sources_cannot_confirm_ps2() {
        let mut input = ConsoleInput {
            ps2: false,
            usb: false,
            serial: false,
        };
        assert!(!input.confirm_ps2(true, Source::Serial));
        assert!(!input.confirm_ps2(true, Source::usb(0, 0)));
        assert!(!input.confirm_ps2(false, Source::Keyboard));
        assert!(!input.available());
        assert!(input.confirm_ps2(true, Source::Keyboard));
        assert!(input.available());
        assert!(!input.confirm_ps2(true, Source::Keyboard));
    }
}

/// GRUB's partition identifier comes from the device it loaded from.
/// A BIOS drive number alone has no reliable mapping to a PCI function.
/// An MBR signature excludes *every* disk with that signature.
#[derive(Clone, Copy)]
pub enum BootPartition {
    Gpt(crate::gpt::Guid),
    Mbr(u32),
}
impl BootPartition {
    pub fn parse(text: &[u8]) -> Option<Self> {
        if let Some(guid) = crate::gpt::Guid::parse(text) {
            return (guid != crate::gpt::Guid::ZERO).then_some(Self::Gpt(guid));
        }
        if text.len() != 11
            || text[8] != b'-'
            || text[9..] == *b"00"
            || !text[9..].iter().all(u8::is_ascii_hexdigit)
        {
            return None;
        }
        let signature = hex32(&text[..8])?;
        (signature != 0).then_some(Self::Mbr(signature))
    }
    // Some loaders report an unset signature. Accept that syntax without
    // turning it into a hint that matches every uninitialized disk.
    fn hint(text: &[u8]) -> bool {
        Self::parse(text).is_some()
            || (text.len() == 11
                && text.starts_with(b"00000000-")
                && &text[9..] != b"00"
                && text[9..].iter().all(u8::is_ascii_hexdigit))
    }
    pub fn matches_entry(self, entry: &[u8]) -> bool {
        matches!(self,Self::Gpt(id) if entry.get(16..32)==Some(id.0.as_slice()))
    }
    pub fn matches_mbr(self, sector: &[u8; 512]) -> bool {
        matches!(self,Self::Mbr(id) if id != 0 && sector[440..444]==id.to_le_bytes())
    }
}

/// Presentation only for admitted 512-byte logical sectors. Keep the first occupied slots and report truncation.
/// Disk admission and boot-source checks still examine the complete array.
#[derive(Clone, Copy)]
pub struct PartitionPreview([Option<Row>; 8]);
#[derive(Clone, Copy)]
struct Row {
    slot: u32,
    kind: Kind,
    start: u64,
    end: u64,
}
#[derive(Clone, Copy)]
enum Kind {
    Gpt(crate::gpt::Guid),
    Mbr(u8),
}

impl PartitionPreview {
    pub const EMPTY: Self = Self([None; 8]);

    pub fn show(
        &self,
        mut out: impl core::fmt::Write,
        summary: DiskSummary,
        sectors: u64,
    ) -> core::fmt::Result {
        let DiskSummary::Sections(total) = summary else {
            return Ok(());
        };
        let mut shown = 0;
        for row in self.0.iter().flatten().take(total as usize) {
            shown += 1;
            write!(out, "    Partition {} ", row.slot)?;
            match row.kind {
                Kind::Mbr(code) => write!(out, "MBR type {code:02X}")?,
                Kind::Gpt(layout::ESP_TYPE) => write!(out, "EFI system")?,
                Kind::Gpt(layout::BIOS_TYPE) => write!(out, "BIOS boot")?,
                Kind::Gpt(crate::gpt::ABSD_TYPE) => write!(out, "ABSD")?,
                Kind::Gpt(id) => write!(
                    out,
                    "GPT {}",
                    core::str::from_utf8(&id.text()).unwrap_or("?")
                )?,
            }
            if row.start == 0 || row.start > row.end || row.end >= sectors {
                writeln!(out, " (invalid sector range)")?;
            } else {
                let mib = (row.end - row.start + 1) / 2048;
                write!(out, "  sectors {}-{}  ", row.start, row.end)?;
                if mib == 0 {
                    writeln!(out, "<1 MiB")?;
                } else {
                    writeln!(out, "{mib} MiB")?;
                }
            }
        }
        if total > shown {
            writeln!(out, "  {} more entries not shown.", total - shown)?;
        }
        Ok(())
    }
}

/// The GPT parser has already bounded and checked the primary geometry.
/// Match the boot partition even when the array fails its checksum.
pub fn inspect_entries<E>(
    page: &mut [u8; RUN],
    header: crate::gpt::Header,
    sources: &[Option<BootPartition>],
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<(Option<u32>, bool), E> {
    inspect_rows(page, header, sources, &mut read, |_, _| {})
}

fn inspect_rows<E>(
    page: &mut [u8; RUN],
    header: crate::gpt::Header,
    sources: &[Option<BootPartition>],
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
    mut visit: impl FnMut(u32, &[u8]),
) -> Result<(Option<u32>, bool), E> {
    let mut slot = 0;
    let mut crc = Crc32::new();
    let mut count = 0;
    let mut boot = false;
    let mut left = (header.entry_count * header.entry_bytes) as usize;
    let mut lba = header.entries_lba;
    while left > 0 {
        let bytes = left.min(RUN);
        read(lba, &mut page[..bytes.next_multiple_of(512)])?;
        crc.update(&page[..bytes]);
        for entry in page[..bytes].chunks_exact(header.entry_bytes as usize) {
            slot += 1;
            if entry[..16] != [0; 16] {
                visit(slot, entry);
                count += 1;
            }
            boot |= sources
                .iter()
                .flatten()
                .any(|source| source.matches_entry(entry));
        }
        left -= bytes;
        lba += 8;
    }
    Ok(((crc.finish() == header.entries_crc).then_some(count), boot))
}

#[derive(Clone, Copy)]
pub enum DiskSummary {
    Unknown,
    Damaged,
    Sections(u32),
    Interrupted,
}

impl core::fmt::Display for DiskSummary {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unknown => out.write_str("No disk layout found"),
            Self::Damaged => out.write_str("Could not check how this disk is divided"),
            Self::Sections(count) => write!(out, "Existing partition entries: {count}"),
            Self::Interrupted => out.write_str("An ABSD installation on this disk did not finish.\n  Installing again will erase it and start over"),
        }
    }
}

/// All observations belong to one identified disk. An I/O error gives
/// no usable label, even if some earlier reads succeeded.
pub struct DiskInspection {
    pub media: bool,
    pub summary: DiskSummary,
    pub label_crc: u32,
}

pub fn inspect_disk<E>(
    buffer: &mut [u8; RUN],
    sectors: u64,
    sources: &[Option<BootPartition>],
    preview: &mut PartitionPreview,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<DiskInspection, E> {
    let mut sector = [0; 512];
    read(ISO_LBA, &mut sector)?;
    let iso = installer_media(&sector);
    let mut mbr = [0; 512];
    read(0, &mut mbr)?;
    let startup = sources
        .iter()
        .flatten()
        .any(|source| source.matches_mbr(&mbr));
    read(1, &mut sector)?;
    let gpt = boot_gpt(buffer, &sector, sectors, sources, &mut read)?;
    let (summary, boot) = disk_summary(buffer, &mbr, &sector, sectors, sources, preview, read)?;
    Ok(DiskInspection {
        media: iso || startup || gpt || boot,
        summary,
        label_crc: crate::gpt::crc32(&sector),
    })
}

/// The second result preserves boot-source exclusion even for damaged
/// primary arrays. The summary itself never determines eligibility.
pub fn disk_summary<E>(
    buffer: &mut [u8; RUN],
    mbr: &[u8; 512],
    primary: &[u8; 512],
    sectors: u64,
    sources: &[Option<BootPartition>],
    preview: &mut PartitionPreview,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<(DiskSummary, bool), E> {
    *preview = PartitionPreview::EMPTY;
    let mut boot = false;
    let mut summary = DiskSummary::Unknown;
    if &primary[..8] == b"EFI PART" {
        summary = DiskSummary::Damaged;
        if let Ok(header) = crate::gpt::header::<()>(primary, sectors) {
            let mut rows = preview.0.iter_mut();
            let (count, found) =
                inspect_rows(buffer, header, sources, &mut read, |slot, entry| {
                    if let Some(row) = rows.next() {
                        *row = Some(Row {
                            slot,
                            kind: Kind::Gpt(crate::gpt::Guid(entry[..16].try_into().unwrap())),
                            start: u64::from_le_bytes(entry[32..40].try_into().unwrap()),
                            end: u64::from_le_bytes(entry[40..48].try_into().unwrap()),
                        });
                    }
                })?;
            boot = found;
            if let Some(count) = count {
                summary = DiskSummary::Sections(count);
            }
        }
    } else if mbr[510..] == [85, 170] {
        let mut count = 0;
        for (i, entry) in mbr[446..510].as_chunks::<16>().0.iter().enumerate() {
            if entry[4] == 0 {
                continue;
            }
            let start = u64::from(u32::from_le_bytes(entry[8..12].try_into().unwrap()));
            let len = u64::from(u32::from_le_bytes(entry[12..16].try_into().unwrap()));
            preview.0[count] = Some(Row {
                slot: i as u32 + 1,
                kind: Kind::Mbr(entry[4]),
                start,
                end: (start + len).saturating_sub(1),
            });
            count += 1;
        }
        summary = DiskSummary::Sections(count as u32);
    }
    if *mbr == [0; 512] && layout::interrupted(sectors, primary, read)? {
        summary = DiskSummary::Interrupted;
    }
    Ok((summary, boot))
}

/// Look for positive evidence of a boot partition, including on a
/// resized disk. A broken seal is no such evidence. Inspect both the
/// current end and an old in-range alternate. Never use this to mount.
pub fn boot_gpt<E>(
    buffer: &mut [u8; RUN],
    primary: &[u8; 512],
    sectors: u64,
    sources: &[Option<BootPartition>],
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<bool, E> {
    if !sources
        .iter()
        .flatten()
        .any(|s| matches!(s, BootPartition::Gpt(_)))
        || sectors < 3
    {
        return Ok(false);
    }
    let alternate = u64::from_le_bytes(primary[32..40].try_into().unwrap());
    let mut page = *primary;
    let old = (&primary[..8] == b"EFI PART" && (2..sectors - 1).contains(&alternate))
        .then_some(alternate);
    for lba in [Some(1), Some(sectors - 1), old].into_iter().flatten() {
        if lba != 1 {
            read(lba, &mut page)?;
        }
        if let Some(header) = crate::gpt::inventory_entries(&page, sectors)
            && inspect_entries(buffer, header, sources, &mut read)?.1
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Also applied when revalidating the consent token.
pub fn identity_issue(serial: &[u8], model: &[u8], sectors: u64) -> Option<&'static str> {
    let printable =
        |s: &[u8]| s.iter().any(u8::is_ascii_graphic) && s.iter().all(|b| matches!(b, 32..=126));
    if (!serial.is_empty() && !printable(serial)) || serial.len() > 20 {
        Some("reports a malformed serial number. Cannot display it reliably.")
    } else if !printable(model) || model.len() > 40 {
        Some("has no usable model name. Use a disk that reports its model.")
    } else if sectors > 1 << 48 {
        Some("exceeds the 48-bit sector limit. Use a smaller disk.")
    } else {
        None
    }
}

/// Encode the exact IDENTIFY serial in a single GRUB word, including
/// embedded spaces and punctuation. An absent serial earns no declaration.
pub fn nvme_word(serial: &[u8]) -> Option<[u8; 52]> {
    if serial.is_empty()
        || serial.len() > 20
        || !serial.iter().all(|b| matches!(b, 32..=126))
        || !serial.iter().any(u8::is_ascii_graphic)
    {
        return None;
    }
    let mut word = [b' '; 52];
    word[..12].copy_from_slice(b" nvme-write=");
    let hex = b"0123456789abcdef";
    for (pair, b) in word[12..].as_chunks_mut::<2>().0.iter_mut().zip(serial) {
        pair[0] = hex[usize::from(b >> 4)];
        pair[1] = hex[usize::from(b & 15)];
    }
    Some(word)
}

pub fn matches_nvme(serial: &[u8], encoded: &[u8]) -> bool {
    nvme_word(serial).is_some_and(|word| &word[12..12 + serial.len() * 2] == encoded)
}

fn serial_word(encoded: &[u8]) -> bool {
    if encoded.len() > 40 || !encoded.len().is_multiple_of(2) {
        return false;
    }
    let mut bytes = [0; 20];
    for (byte, pair) in bytes.iter_mut().zip(encoded.as_chunks::<2>().0) {
        let Ok(text) = core::str::from_utf8(pair) else {
            return false;
        };
        let Ok(value) = u8::from_str_radix(text, 16) else {
            return false;
        };
        *byte = value;
    }
    matches_nvme(&bytes[..encoded.len() / 2], encoded)
}

pub enum StorageProfile {
    Installer,
    Installed(crate::root_binding::Root),
}

pub fn preferred_mac(value: &[u8]) -> Option<[u8; 6]> {
    let mut bytes = [0; 6];
    let mut parts = value.split(|&c| c == b':');
    for byte in &mut bytes {
        let pair = parts.next()?;
        if pair.len() != 2 || !pair.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        *byte = u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    (parts.next().is_none() && crate::rtl8125::valid_mac(bytes)).then_some(bytes)
}

/// Only a validated, identity-bound installed boot can change probe order.
pub fn root_probe<'a>(
    words: impl Iterator<Item = &'a [u8]> + Clone,
) -> Option<crate::pci_selection::Function> {
    if !matches!(parse_profile(words.clone())?, StorageProfile::Installed(_)) {
        return None;
    }
    words
        .filter_map(|w| w.strip_prefix(b"root-probe="))
        .next()
        .and_then(crate::pci_selection::parse)
}

/// The storage scan is a closed profile. In particular a prefilled
/// overwrite token, a second disk selection or a missing GUID is illegal.
pub fn parse_profile<'a>(mut words: impl Iterator<Item = &'a [u8]>) -> Option<StorageProfile> {
    let mut guid = None;
    let mut binding = None;
    let mode = words.next()?;
    let install = mode == b"native-install";
    if !install && mode != b"durable=0" {
        return None;
    }
    const SAFE: u32 = 1 << 19;
    const RESCUE: u32 = 1 << 20;
    let mut seen = 0u32;
    for word in words {
        let bit = match word {
            b"dma-contain=storage" => 1,
            b"halt-on-exit" => 2,
            b"install-overwrite=GUIDED" if install => 4,
            b"install-bios" if install => 2048,
            _ if install
                && word
                    .strip_prefix(b"install-source=")
                    .is_some_and(BootPartition::hint) =>
            {
                512
            }
            _ if install
                && word
                    .strip_prefix(b"loader-source=")
                    .is_some_and(BootPartition::hint) =>
            {
                1024
            }
            b"served" if !install => 4,
            b"fsd" if !install => 16,
            b"safe-mode" if !install => SAFE,
            b"rescue-media" if !install => RESCUE,
            b"net" if !install => 32,
            b"net-rtl8125" if !install => 64,
            _ if !install
                && word
                    .strip_prefix(b"net-prefer=")
                    .and_then(preferred_mac)
                    .is_some() =>
            {
                131072
            }
            _ if !install
                && word
                    .strip_prefix(b"root-probe=")
                    .and_then(crate::pci_selection::parse)
                    .is_some() =>
            {
                262144
            }
            // The physical installed line's orderly end (platform R20).
            b"acpi-poweroff" if !install => 4096,
            b"smp-operator=auto" if !install => 32768,
            // Only what the screen shows.
            crate::console_presentation::DIAGNOSTIC_WORD if !install => 65536,
            _ if !install && word.strip_prefix(b"nvme-write=").is_some_and(serial_word) => 8192,
            b"strict-isolation" => 128,
            b"dma-report" => 256,
            _ if install
                && word
                    .strip_prefix(b"install-payload=")
                    .and_then(hex32)
                    .is_some() =>
            {
                8
            }
            _ if !install && word.starts_with(b"root-bind=") => {
                binding = Some(crate::root_binding::Binding::parse(&word[10..])?);
                16384
            }
            _ if !install && word.starts_with(b"block-partition=") => {
                guid = Some(
                    crate::gpt::Guid::parse(&word[16..])
                        .filter(|g| *g != crate::gpt::Guid::ZERO)?,
                );
                8
            }
            _ => return None,
        };
        if seen & bit != 0 {
            return None;
        }
        seen |= bit;
    }
    if seen & RESCUE != 0 && seen & SAFE == 0 {
        return None;
    }
    if seen & (262144 | SAFE) != 0 && binding.is_none() {
        return None;
    }
    if install {
        (seen & 15 == 15).then_some(StorageProfile::Installer)
    } else if seen & 63 == 63 && !(binding.is_some() && seen & 8192 != 0) {
        Some(StorageProfile::Installed(crate::root_binding::Root {
            guid: guid?,
            binding,
        }))
    } else {
        None
    }
}

#[cfg(test)]
pub fn storage_profile<'a>(words: impl Iterator<Item = &'a [u8]>) -> bool {
    parse_profile(words).is_some()
}

/// Only used while choosing a disk. Never parse a selection as consent.
pub fn selection_digits(command: &[u8]) -> Option<&[u8]> {
    let digits = command
        .strip_prefix(b"install disk ")
        .or_else(|| command.strip_prefix(b"install "))
        .unwrap_or(command);
    (!digits.is_empty() && digits.iter().all(u8::is_ascii_digit)).then_some(digits)
}

pub fn disk_number(command: &[u8], count: usize) -> Option<usize> {
    if command.first() == Some(&b'0') || !command.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let choice = core::str::from_utf8(command).ok()?.parse::<usize>().ok()?;
    (1..=count).contains(&choice).then_some(choice - 1)
}

/// At an erase prompt, discard queued input including reports that
/// require successive polling ticks to reach the line editor. Each turn
/// services the bounded keyboard pumps and discards the resulting text.
pub fn discard_offer_input(mut pump: impl FnMut(), mut drain: impl FnMut()) {
    drain();
    for _ in 0..64 {
        pump();
        drain();
    }
}

/// Use the same one-based range as disk_number. No selection is implicit.
pub fn disk_hint(mut out: impl core::fmt::Write, count: usize) -> core::fmt::Result {
    match count {
        0 => writeln!(out, "No disk is available for installation."),
        1 => writeln!(out, "Type 1 and press Enter to select disk 1."),
        n => writeln!(out, "Type a disk number from 1 to {n} and press Enter."),
    }
}

/// Decimal disk labels, rounded to hundredths for small disks and TB.
pub fn disk_label(
    mut out: impl core::fmt::Write,
    number: usize,
    device: &Device<'_>,
) -> core::fmt::Result {
    let bytes = u128::from(device.sectors) * 512;
    let (scale, unit) = if bytes >= 1_000_000_000_000 {
        (1_000_000_000_000, "TB")
    } else {
        (1_000_000_000, "GB")
    };
    let hundredths = (bytes * 100 + scale / 2) / scale;
    write!(
        out,
        "disk {number}: {}, {}",
        core::str::from_utf8(device.model).unwrap_or("?"),
        hundredths / 100
    )?;
    if !hundredths.is_multiple_of(100) {
        write!(out, ".{:02}", hundredths % 100)?;
    }
    write!(out, " {unit}")?;
    if device.serial.is_empty() {
        writeln!(out, " (no serial number).")
    } else {
        writeln!(
            out,
            " (serial {}).",
            core::str::from_utf8(device.serial).unwrap_or("?")
        )
    }
}
