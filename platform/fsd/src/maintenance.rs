//! Private read-only inspection of one maintenance target. No authorization
//! or writable recovery decision is produced by this report.

use alloc::{format, string::String, vec::Vec};

use absd_fs::{Device, Error, Fs, Kind, OpenFlags};
use sha2::{Digest as _, Sha256};

use crate::{recovery, release, resume, write_guard};

pub const REPORT_VERSION: u64 = 1;
/// Where the inspector leaves its report (or refusal) for the operator's
/// sessions, which mount it read-only; the server binds the inspector's
/// private channel to exactly this directory, read-write.
pub const DIR: &[u8] = b"/var/maintenance";
pub const REPORT: &[u8] = b"/var/maintenance/report.txt";

/// The file server's startup preparation of [`DIR`]: only in a boot that
/// selected the inspection (init passed `--maintenance-channel`) is the
/// directory required and, when absent, created. An ordinary boot neither
/// reads nor writes the path, whatever is there, so its startup is exactly
/// what it was before the inspector existed.
pub fn prepare<D: Device>(fs: &mut Fs<D>, selected: bool) -> Result<(), Error> {
    if !selected {
        return Ok(());
    }
    match fs.stat(DIR) {
        Ok(attr) if attr.kind == Kind::Dir => Ok(()),
        Ok(_) => Err(Error::NotDir),
        Err(Error::NotFound) => fs.mkdir(DIR),
        Err(error) => Err(error),
    }
}
const HASH_BUFFER_BYTES: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceIdentity {
    pub boot_generation: u64,
    pub target_generation: u64,
    pub pci_bus: u8,
    pub pci_device: u8,
    pub pci_function: u8,
    pub vendor: u16,
    pub device: u16,
    pub port: u8,
    pub serial: [u8; 20],
    pub serial_len: usize,
    pub model: [u8; 40],
    pub model_len: usize,
    pub device_sectors: u64,
    pub first_lba: u64,
    pub sectors: u64,
    pub disk_guid: [u8; 16],
    pub partition_guid: [u8; 16],
}

// The refusal carries no detail by design; changing the error type would change the public API.
#[allow(clippy::result_unit_err)]
pub fn decode(bytes: &[u8; 256]) -> Result<(DeviceIdentity, (u64, u64)), ()> {
    let word = |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    let long =
        |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
    if word(0) != REPORT_VERSION
        || long(148) > 20
        || long(192) > 40
        || bytes[196..200].iter().any(|byte| *byte != 0)
        || bytes[216..].iter().any(|byte| *byte != 0)
    {
        return Err(());
    }
    let first_lba = word(80);
    let sectors = word(88);
    let device_sectors = word(72);
    if sectors == 0
        || first_lba
            .checked_add(sectors)
            .is_none_or(|end| end > device_sectors)
    {
        return Err(());
    }
    let mut serial = [0u8; 20];
    serial.copy_from_slice(&bytes[128..148]);
    let mut model = [0u8; 40];
    model.copy_from_slice(&bytes[152..192]);
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&bytes[96..112]);
    let mut partition_guid = [0u8; 16];
    partition_guid.copy_from_slice(&bytes[112..128]);
    Ok((
        DeviceIdentity {
            boot_generation: word(8),
            target_generation: word(16),
            pci_bus: word(24).try_into().map_err(|_| ())?,
            pci_device: word(32).try_into().map_err(|_| ())?,
            pci_function: word(40).try_into().map_err(|_| ())?,
            vendor: word(48).try_into().map_err(|_| ())?,
            device: word(56).try_into().map_err(|_| ())?,
            port: word(64).try_into().map_err(|_| ())?,
            serial,
            serial_len: long(148),
            model,
            model_len: long(192),
            device_sectors,
            first_lba,
            sectors,
            disk_guid,
            partition_guid,
        },
        (word(200), word(208)),
    ))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileHash {
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreservedFile {
    pub path: Vec<u8>,
    pub result: Result<FileHash, Error>,
}

#[derive(Debug)]
pub struct Report {
    pub identity: DeviceIdentity,
    pub fs_id: u64,
    pub sequence: u64,
    pub image_digest: [u8; 32],
    pub release: Result<Vec<u8>, absd_release::Refusal>,
    pub guard: Result<write_guard::State, recovery::Refusal>,
    pub slot: Result<Option<resume::Slot>, recovery::Refusal>,
    pub history: Result<recovery::History, recovery::Refusal>,
    pub files: Vec<PreservedFile>,
    pub target_writes: u64,
    pub target_flushes: u64,
}

fn hash_file<D: Device>(fs: &mut Fs<D>, path: &[u8]) -> Result<FileHash, Error> {
    let attr = fs.stat(path)?;
    if attr.kind != absd_fs::Kind::File {
        return Err(Error::Invalid);
    }
    let handle = fs.open(
        path,
        OpenFlags {
            read: true,
            ..OpenFlags::default()
        },
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; HASH_BUFFER_BYTES];
    let mut offset = 0u64;
    let outcome = loop {
        if offset == attr.size {
            break Ok(());
        }
        let wanted = ((attr.size - offset) as usize).min(HASH_BUFFER_BYTES);
        match fs.read_at(handle, offset, &mut buffer[..wanted]) {
            Ok(0) => break Err(Error::Device(-5)),
            Ok(count) => {
                hash.update(&buffer[..count]);
                offset += count as u64;
            }
            Err(error) => break Err(error),
        }
    };
    let close = fs.close(handle);
    outcome?;
    close?;
    Ok(FileHash {
        size: attr.size,
        sha256: hash.finalize().into(),
    })
}

pub fn inspect<D: Device>(
    device: D,
    identity: DeviceIdentity,
    preserved: &[&[u8]],
    effects: impl FnOnce() -> (u64, u64),
) -> Result<Report, Error> {
    let mut fs = Fs::mount(device, false)?;
    let release = release::select(&mut fs, &absd_release::compiled());
    let guard = write_guard::state(&mut fs);
    let slot = resume::read(&mut fs);
    let history = recovery::history(&mut fs);
    let files = preserved
        .iter()
        .map(|path| PreservedFile {
            path: path.to_vec(),
            result: hash_file(&mut fs, path),
        })
        .collect();
    let (target_writes, target_flushes) = effects();
    Ok(Report {
        identity,
        fs_id: fs.fs_id(),
        sequence: fs.sequence(),
        image_digest: fs.image_digest(),
        release,
        guard,
        slot,
        history,
        files,
        target_writes,
        target_flushes,
    })
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}

/// A GPT GUID in its canonical text (the form the kernel's `BLOCK PARTITION`
/// line and `sgdisk` print): the first three fields are little-endian on disk.
fn guid_text(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (start, end, dash) in [(0, 4, true), (4, 6, true), (6, 8, true), (8, 10, true), (10, 16, false)] {
        let field = &bytes[start..end];
        if end <= 8 {
            for byte in field.iter().rev() {
                out.push_str(&hex(core::slice::from_ref(byte)));
            }
        } else {
            out.push_str(&hex(field));
        }
        if dash {
            out.push('-');
        }
    }
    out
}

fn text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '?'
            }
        })
        .collect()
}

fn guard_name(state: write_guard::State) -> &'static str {
    match state {
        write_guard::State::Fresh => "fresh",
        write_guard::State::Dirty => "dirty",
        write_guard::State::Clean => "clean",
    }
}

pub fn render(report: &Report) -> String {
    let identity = &report.identity;
    let mut out = format!("ABSD_MAINTENANCE_REPORT v{REPORT_VERSION}\n");
    out.push_str(&format!(
        "device pci={:02x}:{:02x}.{} vendor={:04x} device={:04x} port={} serial={} model={} sectors={}\n",
        identity.pci_bus,
        identity.pci_device,
        identity.pci_function,
        identity.vendor,
        identity.device,
        identity.port,
        text(&identity.serial[..identity.serial_len.min(identity.serial.len())]),
        text(&identity.model[..identity.model_len.min(identity.model.len())]),
        identity.device_sectors,
    ));
    out.push_str(&format!(
        "identity boot_generation={} target_generation={}\n",
        identity.boot_generation, identity.target_generation,
    ));
    out.push_str(&format!(
        "partition first_lba={} sectors={} disk_guid={} partition_guid={}\n",
        identity.first_lba,
        identity.sectors,
        guid_text(&identity.disk_guid),
        guid_text(&identity.partition_guid),
    ));
    out.push_str(&format!(
        "selected fs={} seq={} image={}\n",
        report.fs_id,
        report.sequence,
        hex(&report.image_digest),
    ));
    match &report.release {
        Ok(id) => out.push_str(&format!("release {}\n", String::from_utf8_lossy(id))),
        Err(error) => out.push_str(&format!("release refused={error:?}\n")),
    }
    match report.guard {
        Ok(state) => out.push_str(&format!("guard {}\n", guard_name(state))),
        Err(error) => out.push_str(&format!("guard refused={error:?}\n")),
    }
    match &report.slot {
        Ok(Some(resume::Slot::None)) => out.push_str("slot none\n"),
        Ok(Some(resume::Slot::Record(record))) => out.push_str(&format!(
            "slot record id={}\n",
            String::from_utf8_lossy(&record.id)
        )),
        Ok(None) => out.push_str("slot missing\n"),
        Err(error) => out.push_str(&format!("slot refused={error:?}\n")),
    }
    match report.history {
        Ok(history) => {
            if let Some(ledger) = history.ledger {
                out.push_str(&format!(
                    "ledger seq={} boot={} previous={}\n",
                    ledger.seq,
                    String::from_utf8_lossy(&ledger.boot),
                    history.previous.name(),
                ));
            } else {
                out.push_str(&format!(
                    "ledger missing previous={}\n",
                    history.previous.name()
                ));
            }
        }
        Err(error) => out.push_str(&format!("ledger refused={error:?}\n")),
    }
    for file in &report.files {
        let path = String::from_utf8_lossy(&file.path);
        match &file.result {
            Ok(hash) => out.push_str(&format!(
                "file path={} size={} sha256={}\n",
                path,
                hash.size,
                hex(&hash.sha256),
            )),
            Err(error) => out.push_str(&format!("file path={} refused={error:?}\n", path)),
        }
    }
    out.push_str(&format!(
        "target_writes={} target_flushes={}\nABSD_MAINTENANCE_REPORT_END\n",
        report.target_writes, report.target_flushes,
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use absd_fs::SECTOR;

    #[test]
    fn guids_print_in_their_canonical_text() {
        // The fixture's partition 5a8b3c2d-1e4f-4a6b-8c9d-0e1f2a3b4c5d as sgdisk writes it.
        let on_disk = [0x2d, 0x3c, 0x8b, 0x5a, 0x4f, 0x1e, 0x6b, 0x4a, 0x8c, 0x9d, 0x0e, 0x1f, 0x2a, 0x3b, 0x4c, 0x5d];
        assert_eq!(guid_text(&on_disk), "5a8b3c2d-1e4f-4a6b-8c9d-0e1f2a3b4c5d");
    }
    use alloc::rc::Rc;
    use core::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Clone, Default)]
    struct Disk(Rc<RefCell<Image>>);

    #[derive(Default)]
    struct Image {
        sectors: BTreeMap<u64, [u8; SECTOR]>,
        writes: u64,
        flushes: u64,
    }

    impl Device for Disk {
        fn sectors(&self) -> u64 {
            16_384
        }

        fn read(&mut self, sector: u64, buffer: &mut [u8; SECTOR]) -> Result<(), Error> {
            *buffer = self
                .0
                .borrow()
                .sectors
                .get(&sector)
                .copied()
                .unwrap_or([0; SECTOR]);
            Ok(())
        }

        fn write(&mut self, sector: u64, buffer: &[u8; SECTOR]) -> Result<(), Error> {
            let mut image = self.0.borrow_mut();
            image.sectors.insert(sector, *buffer);
            image.writes += 1;
            Ok(())
        }

        fn flush(&mut self) -> Result<(), Error> {
            self.0.borrow_mut().flushes += 1;
            Ok(())
        }
    }

    fn identity() -> DeviceIdentity {
        DeviceIdentity {
            boot_generation: 1,
            target_generation: 1,
            pci_bus: 5,
            pci_device: 0,
            pci_function: 1,
            vendor: 0x8086,
            device: 0x2922,
            port: 0,
            serial: *b"QEMU HARDDISK       ",
            serial_len: 13,
            model: *b"QEMU HARDDISK                           ",
            model_len: 13,
            device_sectors: 32_768,
            first_lba: 4096,
            sectors: 16_384,
            disk_guid: [3; 16],
            partition_guid: [4; 16],
        }
    }

    fn put(fs: &mut Fs<Disk>, path: &[u8], bytes: &[u8]) {
        let handle = fs
            .open(
                path,
                OpenFlags {
                    read: true,
                    write: true,
                    create: true,
                    create_new: false,
                    truncate: true,
                },
            )
            .unwrap();
        fs.write_at(handle, 0, bytes).unwrap();
        fs.close(handle).unwrap();
    }

    #[test]
    fn dirty_image_reports_state_and_bounded_hashes_without_target_effects() {
        let disk = Disk::default();
        absd_fs::format(&mut disk.clone(), 7).unwrap();
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        fs.mkdir(b"/var").unwrap();
        put(
            &mut fs,
            write_guard::PATH,
            &write_guard::State::Dirty.bytes(),
        );
        put(&mut fs, resume::PATH, &resume::none());
        recovery::charge(&mut fs, &[b'1'; 32]).unwrap();
        put(
            &mut fs,
            recovery::SERVED_READY,
            &recovery::format_fact(&[b'1'; 32], None),
        );
        fs.mkdir(b"/absd").unwrap();
        fs.mkdir(b"/releases").unwrap();
        fs.mkdir(b"/releases/dev").unwrap();
        put(&mut fs, release::SELECTED, b"dev\n");
        put(
            &mut fs,
            b"/releases/dev/release",
            &absd_release::encode(&absd_release::compiled()),
        );
        fs.mkdir(b"/home").unwrap();
        fs.mkdir(b"/home/operator").unwrap();
        let sentinel: Vec<u8> = (0..9000).map(|index| (index * 73 % 251) as u8).collect();
        put(&mut fs, b"/home/operator/sentinel", &sentinel);
        fs.sync().unwrap();
        let expected_sequence = fs.sequence();
        let ledger_handle = fs
            .open(
                recovery::LEDGER,
                OpenFlags {
                    read: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap();
        let mut ledger_bytes = [0u8; recovery::LEDGER_BYTES];
        assert_eq!(
            fs.read_at(ledger_handle, 0, &mut ledger_bytes),
            Ok(recovery::LEDGER_BYTES)
        );
        fs.close(ledger_handle).unwrap();
        assert!(
            recovery::parse_ledger(&ledger_bytes).is_some(),
            "ledger={ledger_bytes:?}"
        );
        drop(fs);

        let before = disk.0.borrow();
        let writes = before.writes;
        let flushes = before.flushes;
        drop(before);
        let report = inspect(
            disk.clone(),
            identity(),
            &[b"/home/operator/sentinel", b"/home/operator/missing"],
            || {
                let image = disk.0.borrow();
                (image.writes - writes, image.flushes - flushes)
            },
        )
        .unwrap();

        assert_eq!(REPORT_VERSION, 1);
        assert_eq!(report.identity, identity());
        assert_eq!((report.fs_id, report.sequence), (7, expected_sequence));
        assert_eq!(report.release, Ok(b"dev".to_vec()));
        assert_eq!(report.guard, Ok(write_guard::State::Dirty));
        assert_eq!(report.slot, Ok(Some(resume::Slot::None)));
        assert_eq!(
            report.history.map(|history| history.previous),
            Ok(recovery::Previous::Failed)
        );
        assert_eq!(report.files[0].path, b"/home/operator/sentinel");
        assert_eq!(report.files[0].result.as_ref().unwrap().size, 9000);
        assert_eq!(
            report.files[0].result.as_ref().unwrap().sha256,
            [
                0xd5, 0xbe, 0x81, 0x2b, 0xb6, 0x7f, 0xa2, 0x6d, 0xd2, 0x1f, 0x6d, 0x55, 0x0c, 0xfe,
                0x46, 0x08, 0x0d, 0xa3, 0xcc, 0x94, 0x35, 0x9d, 0x3f, 0x5b, 0x03, 0x2b, 0xf2, 0xbb,
                0x47, 0x46, 0xbb, 0xd2,
            ]
        );
        assert_eq!(report.files[1].result, Err(Error::NotFound));
        assert_eq!((report.target_writes, report.target_flushes), (0, 0));

        let text = render(&report);
        assert!(text.starts_with("ABSD_MAINTENANCE_REPORT v1\n"));
        assert!(text.contains("device pci=05:00.1 vendor=8086 device=2922 port=0 serial=QEMU HARDDISK model=QEMU HARDDISK sectors=32768\n"));
        assert!(text.contains("partition first_lba=4096 sectors=16384 disk_guid=03030303-0303-0303-0303-030303030303 partition_guid=04040404-0404-0404-0404-040404040404\n"));
        assert!(text.contains("guard dirty\n"));
        assert!(
            text.contains("ledger seq=1 boot=11111111111111111111111111111111 previous=failed\n")
        );
        assert!(text.contains("file path=/home/operator/sentinel size=9000 sha256=d5be812bb67fa26dd21f6d550cfe46080da3cc94359d3f5b032bf2bb4746bbd2\n"));
        assert!(text.contains("file path=/home/operator/missing refused=NotFound\n"));
        assert!(text.ends_with("target_writes=0 target_flushes=0\nABSD_MAINTENANCE_REPORT_END\n"));
    }

    #[test]
    fn kernel_identity_record_decodes_exactly() {
        let mut bytes = [0u8; 256];
        let mut word = |offset: usize, value: u64| {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        };
        for (offset, value) in [
            (0, 1),
            (8, 1),
            (16, 1),
            (24, 5),
            (32, 0),
            (40, 1),
            (48, 0x8086),
            (56, 0x2922),
            (64, 0),
            (72, 32_768),
            (80, 4096),
            (88, 16_384),
            (148, 13),
            (192, 13),
            (200, 0),
            (208, 0),
        ] {
            word(offset, value);
        }
        bytes[96..112].fill(3);
        bytes[112..128].fill(4);
        bytes[128..148].copy_from_slice(b"QEMU HARDDISK       ");
        bytes[152..192].copy_from_slice(b"QEMU HARDDISK                           ");

        assert_eq!(decode(&bytes), Ok((identity(), (0, 0))));
    }
}
