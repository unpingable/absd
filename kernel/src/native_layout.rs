//! ABSDINS2 carries optional BIOS, ESP and state runs. Generate the two tables from
//! the identified disk. Publish the protective MBR after both regions verify.
use crate::gpt::{self, Crc32, Guid, crc32};
use crate::native_installer::{ABSD_END, ABSD_FIRST, Device, Disk, Outcome, write_failure};

pub(super) const ESP_TYPE: Guid = Guid([
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
]);

// 21686148-6449-6E6F-744E-656564454649 in GPT byte order.
pub(super) const BIOS_TYPE: Guid = Guid(*b"Hah!IdontNeedEFI");

pub(super) struct Layout {
    bios: bool,
    sectors: u64,
    disk: Guid,
    entries: [u8; 512],
    root: Guid,
    patch: u64,
    location: [u8; 3],
    binding: crate::root_binding::Binding,
    loader: u64,
    fat: u32,
}

// Public identifiers only. Domain-separate six hashes of the entire
// transcript so the result is not expanded from one small seed. core has
// SipHash in no_std, while std's suggested DefaultHasher is unavailable.
#[allow(deprecated)]
pub(super) fn mixed_words(
    device: &Device<'_>,
    old: [u8; 16],
    crc: u32,
    timing: [u64; 7],
    rtc: i64,
) -> [u64; 6] {
    use core::hash::{Hash, Hasher, SipHasher};
    core::array::from_fn(|i| {
        let mut h = SipHasher::new();
        (
            b"ABSD install name",
            i,
            device.route,
            device.serial,
            device.model,
            device.sectors,
            old,
            crc,
            timing,
            rtc,
        )
            .hash(&mut h);
        h.finish()
    })
}

pub(super) fn random_words(mut draw: impl FnMut() -> Option<u64>) -> Option<[u64; 6]> {
    let mut words = [0; 6];
    for i in 0..words.len() {
        let value = draw()?;
        if value == 0 || value == u64::MAX || words[..i].contains(&value) {
            return None;
        }
        words[i] = value;
    }
    Some(words)
}

impl Layout {
    pub(super) fn new(
        device: &Device<'_>,
        payload: &[u8],
        words: [u64; 6],
        bios: bool,
    ) -> Result<Self, &'static str> {
        if device.route[1] >= 32 || device.route[2] >= 8 {
            return Err("invalid-controller-location");
        }
        let guid = |n: usize| {
            let mut bytes = [0; 16];
            bytes[..8].copy_from_slice(&words[n * 2].to_le_bytes());
            bytes[8..].copy_from_slice(&words[n * 2 + 1].to_le_bytes());
            // UUIDv4 in GPT byte order.
            bytes[7] = (bytes[7] & 15) | 0x40;
            bytes[8] = (bytes[8] & 63) | 0x80;
            Guid(bytes)
        };
        let [disk, esp, root] = [guid(0), guid(1), guid(2)];
        let (entries, fat) = Self::partition_entries(disk, esp, root, bios)?;
        Ok(Self {
            bios,
            sectors: device.sectors,
            disk,
            entries,
            root,
            fat,
            patch: super::u64_at(payload, 8),
            location: [device.route[0], device.route[1], device.route[2]],
            binding: crate::root_binding::Binding::encode(disk, root, device),
            loader: super::u64_at(payload, 20),
        })
    }

    fn partition_entries(
        disk: Guid,
        esp: Guid,
        root: Guid,
        bios: bool,
    ) -> Result<([u8; 512], u32), &'static str> {
        // The first field of the ESP GUID is also its 32-bit FAT serial.
        let fat = super::u32_at(&esp.0, 0);
        if fat == 0 || disk == esp || disk == root || esp == root {
            return Err("Unusable install identities");
        }
        // Domain-separate the additional partition name without
        // changing the entropy contract of legacy installations.
        let mut boot = disk;
        boot.0[0] ^= 1;
        if bios && (boot == root || boot == esp) {
            return Err("Unusable install identities");
        }
        let mut entries = [0; 512];
        for (i, (kind, start, end, name)) in [
            (ESP_TYPE, 2048, ABSD_FIRST, "ABSD EFI"),
            (gpt::ABSD_TYPE, ABSD_FIRST, ABSD_END, "ABSD"),
            (BIOS_TYPE, 34, 2048, "BIOS Boot"),
        ]
        .into_iter()
        .take(if bios { 3 } else { 2 })
        .enumerate()
        {
            let e = &mut entries[i * 128..][..128];
            e[..16].copy_from_slice(&kind.0);
            e[16..32].copy_from_slice(&[esp, root, boot][i].0);
            e[32..40].copy_from_slice(&start.to_le_bytes());
            e[40..48].copy_from_slice(&(end - 1).to_le_bytes());
            for (pair, ch) in e[56..]
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .zip(name.encode_utf16())
            {
                pair.copy_from_slice(&ch.to_le_bytes());
            }
        }
        Ok((entries, fat))
    }

    fn header(&self, primary: bool) -> [u8; 512] {
        Self::gpt_header(self.sectors, self.disk, &self.entries, primary)
    }

    fn gpt_header(sectors: u64, disk: Guid, entries: &[u8; 512], primary: bool) -> [u8; 512] {
        let last = sectors - 1;
        let (here, other, table) = if primary {
            (1, last, 2)
        } else {
            (last, 1, last - 32)
        };
        let mut h = [0; 512];
        h[..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&65536u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        for (p, v) in [
            (24, here),
            (32, other),
            (40, 34),
            (48, last - 33),
            (72, table),
        ] {
            h[p..p + 8].copy_from_slice(&v.to_le_bytes());
        }
        h[56..72].copy_from_slice(&disk.0);
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        let mut crc = Crc32::new();
        crc.update(entries);
        for _ in 1..32 {
            crc.update(&[0; 512]);
        }
        h[88..92].copy_from_slice(&crc.finish().to_le_bytes());
        let seal = crc32(&h[..92]);
        h[16..20].copy_from_slice(&seal.to_le_bytes());
        h
    }

    fn mbr(&self, payload: &[u8]) -> [u8; 512] {
        let mut m = [0; 512];
        if self.bios {
            // The template and entire core were verified before this
            // point. Never accept disk identity or partitions from it.
            let start = super::HEADER + 16;
            m[..440].copy_from_slice(&payload[start..start + 440]);
        }
        m[447..454].copy_from_slice(&[0, 2, 0, 0xee, 255, 255, 255]);
        m[454] = 1;
        m[458..462].copy_from_slice(
            &u32::try_from(self.sectors - 1)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        m[510..].copy_from_slice(&[0x55, 0xaa]);
        m
    }

    // Only checked placeholders are personalized, identically on readback.
    fn run<'a>(
        &self,
        lba: u64,
        data: &'a [u8],
        fields: &super::setup::Personalization,
        scratch: &'a mut [u8; 4096],
    ) -> &'a [u8] {
        if let Some(field) = fields.field(lba) {
            scratch[..data.len()].copy_from_slice(data);
            scratch[..field.len()].copy_from_slice(field);
            return &scratch[..data.len()];
        }
        let start = lba * 512;
        let within = start..start + data.len() as u64;
        if !within.contains(&self.patch) && !within.contains(&self.loader) && lba > 2054 {
            return data;
        }
        scratch[..data.len()].copy_from_slice(data);
        for sector in [2048, 2054] {
            let at = sector * 512 + 67;
            if within.contains(&at) {
                scratch[(at - start) as usize..][..4].copy_from_slice(&self.fat.to_le_bytes());
            }
        }
        if within.contains(&self.patch) {
            let at = (self.patch - start) as usize;
            scratch[at..at + 36].copy_from_slice(&self.root.text());
            scratch[at + 47..at + 151].copy_from_slice(&self.binding.text());
            // Old payloads end the command immediately after the binding.
            let tail = &mut scratch[at + 151..data.len()];
            if tail.starts_with(super::PROBE_TEMPLATE) {
                let [bus, device, function] = self.location;
                let hex = |n: u8| b"0123456789abcdef"[usize::from(n & 15)];
                tail[12..19].copy_from_slice(&[
                    hex(bus >> 4),
                    hex(bus),
                    b':',
                    hex(device >> 4),
                    hex(device),
                    b'.',
                    hex(function),
                ]);
            }
        }
        if within.contains(&self.loader) {
            let text = &mut scratch[(self.loader - start) as usize..][..9];
            // The hyphen is already in the validated search string.
            for (i, pos) in [0, 1, 2, 3, 5, 6, 7, 8].into_iter().enumerate() {
                text[pos] = b"0123456789ABCDEF"[((self.fat >> (28 - 4 * i)) & 15) as usize];
            }
        }
        &scratch[..data.len()]
    }

    pub(super) fn commit(
        &self,
        disk: &mut impl Disk,
        payload: &[u8],
        fields: &super::setup::Personalization,
        buffer: &mut [u8; 4096],
        scratch: &mut [u8; 4096],
    ) -> Outcome {
        for primary in [false, true] {
            let last = self.sectors - 1;
            let (table, header) = if primary { (2, 1) } else { (last - 32, last) };
            for verify in [false, true] {
                let mut transfer = |lba: u64, bytes: &[u8]| -> Result<(), Outcome> {
                    if !verify {
                        return disk
                            .write(lba, bytes)
                            .map_err(|e| write_failure(e, "write"));
                    }
                    let read = &mut buffer[..bytes.len()];
                    disk.read(lba, read)
                        .map_err(|_| Outcome::Incomplete("readback"))?;
                    if read != bytes {
                        return Err(Outcome::Incomplete("readback"));
                    }
                    Ok(())
                };
                if !primary {
                    for (lba, data) in super::records(payload) {
                        if lba < 2048 && !self.bios {
                            continue;
                        }
                        if let Err(e) = transfer(lba, self.run(lba, data, fields, scratch)) {
                            return e;
                        }
                    }
                }
                if let Err(e) = transfer(table, &self.entries)
                    .and_then(|_| transfer(header, &self.header(primary)))
                {
                    return e;
                }
                // The other 31 sectors were zeroed by the erase. Check
                // these too before making the disk bootable.
                if verify {
                    for n in 1..32 {
                        if let Err(e) = transfer(table + n, &[0; 512]) {
                            return e;
                        }
                    }
                } else if let Err(e) = disk.flush() {
                    return write_failure(e, "flush");
                }
            }
        }
        if let Err(e) = disk.write(0, &self.mbr(payload)).and_then(|_| disk.flush()) {
            return write_failure(e, "commit");
        }
        if disk.read(0, &mut buffer[..512]).is_err() || buffer[..512] != self.mbr(payload) {
            return Outcome::Incomplete("mbr-readback");
        }
        Outcome::Installed
    }
}

// The portable media builder emits both ABSDBOOT boot sectors in the first
// ESP run. A FAT signature by itself says nothing about who wrote it.
fn portable_esp(boot: &[u8; 512]) -> bool {
    boot[11..17] == [0, 2, 1, 32, 0, 2]
        && super::u32_at(boot, 28) == 2048
        && u64::from(super::u32_at(boot, 32)) == ABSD_FIRST - 2048
        && boot[50..52] == [6, 0]
        && boot[66] == 0x29
        && super::u32_at(boot, 67) != 0
        && &boot[71..90] == b"ABSDBOOT   FAT32   "
        && boot[510..] == [0x55, 0xaa]
}

fn uuid_v4(guid: Guid) -> bool {
    guid.0[7] >> 4 == 4 && guid.0[8] >> 6 == 2
}

// Only the first array sector is written. Check all the other bytes too,
// so comparing regenerated headers below checks the CRC of the actual array.
fn empty_padding<E>(
    table: u64,
    read: &mut impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<bool, E> {
    // Leave room on the boot stack for the caller's identity sectors.
    const BATCH: usize = 4;
    let mut page = [0; BATCH * 512];
    for offset in (1..32).step_by(BATCH) {
        let bytes = &mut page[..BATCH.min((32 - offset) as usize) * 512];
        read(table + offset, bytes)?;
        if bytes.iter().any(|&b| b != 0) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Inventory only, after finding a zero MBR. Match prefixes of commit() or
/// the surviving backup during erase. Conflicting metadata always wins over
/// a weaker signature, in particular an ESP cannot excuse a bad backup.
pub(super) fn interrupted<E>(
    sectors: u64,
    primary: &[u8; 512],
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<bool, E> {
    const ZERO: [u8; 512] = [0; 512];
    if sectors < super::MIN_SECTORS || (*primary != ZERO && &primary[..8] != b"EFI PART") {
        return Ok(false);
    }
    let tail = sectors - super::TOKEN_TAIL;
    let mut backup = ZERO;
    let mut entries = ZERO;
    read(sectors - 1, &mut backup)?;
    read(tail, &mut entries)?;

    // A single erase or layout command spans both boot sectors, but
    // either copy can survive alone. Two nonzero copies must agree.
    let mut boot = ZERO;
    let mut other = ZERO;
    read(2048, &mut boot)?;
    read(2054, &mut other)?;
    if boot == ZERO {
        boot = other;
    } else if other != ZERO && boot != other {
        return Ok(false);
    }
    if boot == ZERO && backup == ZERO {
        return Ok(false);
    }
    if boot != ZERO && !portable_esp(&boot) {
        return Ok(false);
    }

    read(2, &mut other)?;
    if backup == ZERO {
        // ESP, then backup entries, then backup header. No primary yet.
        if *primary != ZERO || other != ZERO {
            return Ok(false);
        }
    } else if other != ZERO || *primary != ZERO {
        // The primary entries must precede their header.
        if boot == ZERO || other != entries {
            return Ok(false);
        }
    }
    if entries != ZERO {
        let esp = Guid(entries[16..32].try_into().unwrap());
        let root = Guid(entries[144..160].try_into().unwrap());
        let bios = entries[256..272] == BIOS_TYPE.0;
        let mut disk = Guid(backup[56..72].try_into().unwrap());
        if backup == ZERO && bios {
            // Before the header, the BIOS GUID already encodes the disk ID.
            disk.0.copy_from_slice(&entries[272..288]);
            disk.0[0] ^= 1;
        }
        if !uuid_v4(esp) || !uuid_v4(root) || ((backup != ZERO || bios) && !uuid_v4(disk)) {
            return Ok(false);
        }
        let Ok((expected, fat)) = Layout::partition_entries(disk, esp, root, bios) else {
            return Ok(false);
        };
        if entries != expected
            || (boot != ZERO && super::u32_at(&boot, 67) != fat)
            || (backup != ZERO && backup != Layout::gpt_header(sectors, disk, &entries, false))
            || (*primary != ZERO && *primary != Layout::gpt_header(sectors, disk, &entries, true))
        {
            return Ok(false);
        }
    } else if backup != ZERO {
        return Ok(false);
    }
    Ok(empty_padding(2, &mut read)? && empty_padding(tail, &mut read)?)
}
