//! Bounded native disk installer (#143). Payload is trusted boot-media data;
//! CRC32 detects damage, not a malicious replacement of boot media.
//!
//! Two consent policies, chosen by the boot line, never inferred:
//! - blank (`install-consent=CRC32`): the QEMU pilot; the whole disk must read
//!   zero before anything is written;
//! - overwrite (`install-overwrite=TOKEN`, S2 of the Igner install plan): the
//!   inspect boot prints a token over the disk identity, the first 2048 and
//!   last 33 sectors and the payload CRC. The commit boot recomputes it on the
//!   re-identified disk immediately before the first write, then zeroes both
//!   install regions, flushes, and runs the same write order. Only the regions
//!   about to be erased are read; the unallocated span keeps its bytes.
use crate::gpt::{Crc32, crc32};

pub const ABSD_FIRST: u64 = 526_336;
pub const ABSD_END: u64 = ABSD_FIRST + 4_194_304;
pub const MIN_SECTORS: u64 = ABSD_END + 33;
/// Sectors at the head the token covers: protective MBR, primary GPT and
/// everything before the ESP.
pub const TOKEN_HEAD: u64 = 2048;
/// Sectors at the tail the token covers: the backup GPT.
pub const TOKEN_TAIL: u64 = 33;
/// The payload is a Multiboot2 module, bounded by the install regions it may
/// describe (every 4 KiB run of LBA 0..ABSD_END plus the backup GPT) and
/// their record headers.
pub const MAX_RECORDS: u32 = (ABSD_END / 8 + 16) as u32;
pub const MAX_PAYLOAD: usize = HEADER + (ABSD_END as usize + 33) * 512 + MAX_RECORDS as usize * 16;
const HEADER: usize = 128;
const RUN: usize = 4096;

pub struct Device<'a> {
    pub serial: &'a [u8],
    pub model: &'a [u8],
    pub sectors: u64,
    pub unique: bool,
    pub writable: bool,
}
#[derive(Debug, Clone, Copy)]
pub struct IoError;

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
    /// Arm the session; false when the link is not established now.
    fn begin_session(&mut self) -> bool;
    fn same_disk(&mut self, device: &Device<'_>) -> bool;
    /// The armed session still holds.
    fn session_intact(&mut self) -> bool;
    /// Erase progress in sectors, every [`PROGRESS_SECTORS`] and at the end
    /// (the operator's screen would otherwise stop for minutes).
    fn progress(&mut self, done: u64, total: u64);
}

/// Sectors between erase progress reports: 256 MiB.
pub const PROGRESS_SECTORS: u64 = 524_288;

/// A boot word's value as exactly eight lower-case hexadecimal digits (the
/// consent CRC, the overwrite token, the payload CRC). Anything else,
/// including the shipped commit entry's `TYPETOKEN` placeholder, is `None`.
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

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Installed,
    Refused(&'static str),
    Incomplete(&'static str),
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
fn validate(payload: &[u8], device: &Device<'_>) -> Result<(), &'static str> {
    if payload.len() < HEADER || payload.len() > MAX_PAYLOAD || &payload[..8] != b"ABSDINS1" {
        return Err("payload-header");
    }
    if !device.unique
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
        end = next;
        at += 16 + length;
    }
    if at != payload.len() {
        return Err("payload-trailing");
    }
    Ok(())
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
    validate(payload, device)?;
    let mut crc = Crc32::new();
    crc.update(b"ABSDTOK1");
    crc.update(&padded::<20>(device.serial));
    crc.update(&padded::<40>(device.model));
    crc.update(&device.sectors.to_le_bytes());
    let mut buffer = [0u8; RUN];
    for (first, end) in [
        (0, TOKEN_HEAD),
        (device.sectors - TOKEN_TAIL, device.sectors),
    ] {
        let mut lba = first;
        while lba < end {
            let sectors = (end - lba).min((RUN / 512) as u64) as usize;
            let bytes = &mut buffer[..sectors * 512];
            disk.read(lba, bytes).map_err(|_| "token-read")?;
            crc.update(bytes);
            lba += sectors as u64;
        }
    }
    crc.update(&crc32(payload).to_le_bytes());
    Ok(crc.finish())
}

pub fn install(
    disk: &mut (impl Disk + Reidentify),
    payload: &[u8],
    device: Device<'_>,
    consent: Consent,
) -> Outcome {
    let mut buffer = [0u8; RUN];
    match consent {
        Consent::None => return Outcome::Refused("consent"),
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
                if disk.read(lba, bytes).is_err() {
                    return Outcome::Refused("preflight-read");
                }
                if bytes.iter().any(|b| *b != 0) {
                    return Outcome::Refused("not-blank");
                }
                lba += sectors as u64;
            }
        }
        Consent::Overwrite(expected) => {
            if let Err(reason) = validate(payload, &device) {
                return Outcome::Refused(reason);
            }
            // Immediately before the first write, inside one link session:
            // the same disk, then the same bytes the owner's token was
            // computed over, then the session still unbroken.
            if !disk.begin_session() {
                return Outcome::Refused("link-session");
            }
            if !disk.same_disk(&device) {
                return Outcome::Refused("reidentify");
            }
            match token(disk, payload, &device) {
                Ok(found) if found == expected => {}
                Ok(_) => return Outcome::Refused("token"),
                Err(reason) => return Outcome::Refused(reason),
            }
            if !disk.session_intact() {
                return Outcome::Refused("link-changed");
            }
            // Erase both install regions so sparse records over old bytes
            // leave nothing stale (old FAT sectors, old state). LBA 0 goes
            // first: the old install stops being bootable before anything new
            // is written.
            buffer.fill(0);
            let total = ABSD_END + 33;
            let mut done = 0;
            for (first, end) in [(0, ABSD_END), (device.sectors - 33, device.sectors)] {
                let mut lba = first;
                while lba < end {
                    let sectors = (end - lba).min((RUN / 512) as u64) as usize;
                    if disk.write(lba, &buffer[..sectors * 512]).is_err() {
                        return Outcome::Incomplete("erase");
                    }
                    lba += sectors as u64;
                    done += sectors as u64;
                    if done.is_multiple_of(PROGRESS_SECTORS) || done == total {
                        disk.progress(done, total);
                    }
                }
            }
            if disk.flush().is_err() {
                return Outcome::Incomplete("erase-flush");
            }
            if !disk.session_intact() {
                return Outcome::Incomplete("link-changed");
            }
            let outcome = commit(disk, payload, &mut buffer);
            if outcome == Outcome::Installed && !disk.session_intact() {
                return Outcome::Incomplete("link-changed");
            }
            return outcome;
        }
    }
    commit(disk, payload, &mut buffer)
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
            if !data.is_empty() && disk.write(lba, data).is_err() {
                return Outcome::Incomplete("write");
            }
        }
        if primary
            && let Some((_, data)) = records(payload).find(|(lba, _)| *lba == 0)
            && disk.write(0, &data[..512]).is_err()
        {
            return Outcome::Incomplete("write");
        }
        if disk.flush().is_err() {
            return Outcome::Incomplete("flush");
        }
        for (lba, data) in records(payload).filter(|(lba, _)| (*lba < 34) == primary) {
            let bytes = &mut buffer[..data.len()];
            if disk.read(lba, bytes).is_err() || bytes != data {
                return Outcome::Incomplete("readback");
            }
        }
    }
    Outcome::Installed
}
