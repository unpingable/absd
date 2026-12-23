use crate::native_installer::{
    self as installer, Consent, Device, Disk, IoError, Outcome, Reidentify,
};
use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

// Script fresh, distinct draws without depending on host CPU features.
fn draw() -> Option<u64> {
    use core::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0xabcd_1234);
    Some(NEXT.fetch_add(1, Ordering::Relaxed))
}

fn install(
    disk: &mut (impl Disk + Reidentify),
    payload: &[u8],
    device: Device<'_>,
    consent: Consent,
) -> Outcome {
    installer::install_with_setup(
        disk,
        payload,
        device,
        consent,
        &installer::Setup::default(),
        Some(crate::survey_facts::PortableLoader::Efi64),
        draw,
    )
}

#[derive(Default)]
struct MemoryDisk {
    source: Option<&'static str>,
    data: BTreeMap<u64, [u8; 512]>,
    writes: usize,
    write_order: Vec<u64>,
    write_sectors: Vec<u8>,
    flushes: usize,
    fail_write: bool,
    fail_flush: bool,
    corrupt_readback: bool,
    /// Writes after which every write fails (the erase-failure case).
    fail_write_after: Option<usize>,
    /// Flushes after which every flush fails.
    fail_flush_after: Option<usize>,
    /// The disk answers a second IDENTIFY differently.
    swapped: bool,
    reidentified: usize,
    /// The link cannot be established at arming.
    no_link: bool,
    /// The port latches a link change after this many reads (a disk swapped
    /// on the same port); from then on every command fails, as the binding's.
    link_drop_after_reads: Option<usize>,
    /// The same, after this many writes.
    link_drop_after_writes: Option<usize>,
    reads: usize,
    armed: bool,
    refused_writes: usize,
    progress: Vec<(u64, u64)>,
}
impl MemoryDisk {
    fn link_dropped(&self) -> bool {
        self.link_drop_after_reads.is_some_and(|n| self.reads >= n)
            || self
                .link_drop_after_writes
                .is_some_and(|n| self.writes >= n)
    }
}
impl Reidentify for MemoryDisk {
    fn identity_source(&mut self, source: &'static str) {
        self.source = Some(source);
    }
    fn begin_session(&mut self) -> Result<bool, IoError> {
        self.armed = !self.no_link;
        Ok(self.armed)
    }
    fn same_disk(&mut self, _device: &Device<'_>) -> Result<bool, IoError> {
        self.reidentified += 1;
        Ok(!self.swapped)
    }
    fn session_intact(&mut self) -> Result<bool, IoError> {
        Ok(self.armed && !self.link_dropped())
    }
    fn progress(&mut self, done: u64, total: u64) {
        self.progress.push((done, total));
    }
}
impl Disk for MemoryDisk {
    fn read(&mut self, lba: u64, bytes: &mut [u8]) -> Result<(), IoError> {
        if self.armed && self.link_dropped() {
            return Err(IoError::Device);
        }
        self.reads += 1;
        for (i, sector) in bytes.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            sector.copy_from_slice(self.data.get(&(lba + i as u64)).unwrap_or(&[0; 512]));
        }
        if self.corrupt_readback && self.writes > 0 {
            bytes[0] ^= 1;
        }
        Ok(())
    }
    fn write(&mut self, lba: u64, bytes: &[u8]) -> Result<(), IoError> {
        if self.armed && self.link_dropped() {
            self.refused_writes += 1;
            return Err(IoError::Device);
        }
        self.writes += 1;
        self.write_order.push(lba);
        self.write_sectors
            .push((bytes.len() / 512).try_into().unwrap());
        if self.fail_write || self.fail_write_after.is_some_and(|n| self.writes > n) {
            return Err(IoError::Device);
        }
        // Zero sectors are not stored: an erase of the install regions
        // would otherwise hold gigabytes.
        for (i, sector) in bytes.as_chunks::<512>().0.iter().enumerate() {
            if sector.iter().all(|b| *b == 0) {
                self.data.remove(&(lba + i as u64));
            } else {
                self.data.insert(lba + i as u64, *sector);
            }
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.flushes += 1;
        if self.fail_flush || self.fail_flush_after.is_some_and(|n| self.flushes > n) {
            Err(IoError::Device)
        } else {
            Ok(())
        }
    }
}
fn device() -> Device<'static> {
    Device {
        route: [0; 8],
        serial: b"test",
        model: b"QEMU HARDDISK",
        sectors: installer::MIN_SECTORS,
        unique: true,
        writable: true,
    }
}
fn payload() -> Vec<u8> {
    let mut p = vec![0; 128];
    p[..8].copy_from_slice(b"ABSDINS1");
    p[8..16].copy_from_slice(&installer::MIN_SECTORS.to_le_bytes());
    p[16..20].copy_from_slice(&2u32.to_le_bytes());
    p[20..24].copy_from_slice(b"test");
    p[40..53].copy_from_slice(b"QEMU HARDDISK");
    // Sorted head and tail records. The primary GPT is committed last.
    for lba in [0, installer::MIN_SECTORS - 1] {
        p.extend_from_slice(&lba.to_le_bytes());
        p.extend_from_slice(&512u32.to_le_bytes());
        p.extend_from_slice(&[0; 4]);
        p.extend_from_slice(&[0x5a; 512]);
    }
    p
}
fn run(d: &mut MemoryDisk, p: &[u8], dev: Device<'_>) -> Outcome {
    install(d, p, dev, Consent::Blank(crate::gpt::crc32(p)))
}
#[test]
fn no_consent_is_no_io_or_write() {
    let mut d = MemoryDisk::default();
    assert_eq!(
        install(&mut d, &payload(), device(), Consent::None),
        Outcome::Refused("consent")
    );
    assert_eq!((d.writes, d.flushes), (0, 0));
}
#[test]
fn installs_flushes_and_rejects_repeat() {
    let mut d = MemoryDisk::default();
    assert_eq!(run(&mut d, &payload(), device()), Outcome::Installed);
    assert_eq!((d.writes, d.flushes), (2, 2));
    let before = d.data.clone();
    assert_eq!(
        run(&mut d, &payload(), device()),
        Outcome::Refused("not-blank")
    );
    assert_eq!(d.data, before);
}
#[test]
fn rejects_wrong_identity_geometry_ambiguity_and_readonly_before_write() {
    let p = payload();
    for dev in [
        Device {
            serial: b"other",
            ..device()
        },
        Device {
            model: b"other",
            ..device()
        },
        Device {
            sectors: device().sectors + 1,
            ..device()
        },
        Device {
            unique: false,
            ..device()
        },
        Device {
            writable: false,
            ..device()
        },
    ] {
        let mut d = MemoryDisk::default();
        assert!(matches!(run(&mut d, &p, dev), Outcome::Refused(_)));
        assert_eq!(d.writes, 0);
    }
}
#[test]
fn detects_corrupt_payload_and_wrong_consent() {
    let mut d = MemoryDisk::default();
    let p = payload();
    let mut bad = p.clone();
    bad[150] ^= 1;
    assert_eq!(
        install(
            &mut d,
            &bad,
            device(),
            Consent::Blank(crate::gpt::crc32(&p))
        ),
        Outcome::Refused("payload-crc")
    );
    assert_eq!(d.writes, 0);
}
#[test]
fn refuses_nonempty_bytes_outside_first_mib_and_in_unallocated_space() {
    for lba in [
        2048,
        installer::ABSD_FIRST + 77,
        installer::MIN_SECTORS - 34,
    ] {
        let mut d = MemoryDisk::default();
        d.data.insert(lba, [1; 512]);
        assert_eq!(
            run(&mut d, &payload(), device()),
            Outcome::Refused("not-blank")
        );
        assert_eq!(d.writes, 0);
    }
}
#[test]
fn write_flush_and_readback_failures_are_incomplete() {
    for mut d in [
        MemoryDisk {
            fail_write: true,
            ..Default::default()
        },
        MemoryDisk {
            fail_flush: true,
            ..Default::default()
        },
        MemoryDisk {
            corrupt_readback: true,
            ..Default::default()
        },
    ] {
        assert!(matches!(
            run(&mut d, &payload(), device()),
            Outcome::Incomplete(_)
        ));
    }
}
#[test]
fn refuses_truncation_trailing_bytes_overlap_out_of_bounds_and_unallocated_writes() {
    let p = payload();
    let mut variants = vec![p[..p.len() - 1].to_vec(), [p.as_slice(), &[0]].concat()];
    for lba in [0, installer::MIN_SECTORS] {
        let mut bad = p.clone();
        bad[656..664].copy_from_slice(&lba.to_le_bytes());
        variants.push(bad);
    }
    let mut bad = p.clone();
    bad[136..140].copy_from_slice(&u32::MAX.to_le_bytes());
    variants.push(bad);
    for bad in variants {
        let mut d = MemoryDisk::default();
        assert!(matches!(run(&mut d, &bad, device()), Outcome::Refused(_)));
        assert_eq!(d.writes, 0);
    }
}

#[test]
fn shared_v1_golden_vector_matches_native_fixture() {
    let hex = include_str!("../tests/native-installer-v1.hex")
        .split_whitespace()
        .collect::<std::string::String>();
    let bytes = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<u8>>();
    assert_eq!(bytes, payload());
}

#[test]
fn protective_mbr_is_last_even_in_a_multisector_primary_record() {
    let mut p = payload();
    // Extend the first record to include the primary GPT header and entries.
    p[136..140].copy_from_slice(&4096u32.to_le_bytes());
    p.splice(656..656, [0x5a; 3584]);
    let mut disk = MemoryDisk::default();
    assert_eq!(run(&mut disk, &p, device()), Outcome::Installed);
    assert_eq!(disk.write_order, [installer::MIN_SECTORS - 1, 1, 0]);
    assert_eq!(disk.flushes, 2);
}

#[test]
fn census_counts_every_nonzero_det_without_a_signature_requirement() {
    for det in 0..16 {
        for upper in [0, 0x130, 0xffff_fff0] {
            assert_eq!(
                crate::ahci_command::installer_port_present(upper | det),
                det != 0
            );
        }
    }
}

// S2/S3 of the Igner install plan: consent-bound overwrite and served payloads.

/// A disk with an unallocated span between the state partition and the
/// backup GPT, as every real disk has.
const BIG: u64 = installer::MIN_SECTORS + 1024;

fn big_device() -> Device<'static> {
    Device {
        sectors: BIG,
        ..device()
    }
}

fn big_payload() -> Vec<u8> {
    let mut p = payload();
    p[8..16].copy_from_slice(&BIG.to_le_bytes());
    p[656..664].copy_from_slice(&(BIG - 1).to_le_bytes());
    p
}

#[test]
fn records_in_the_unallocated_span_are_refused() {
    for lba in [installer::ABSD_END, installer::ABSD_END + 9, BIG - 34] {
        let mut bad = big_payload();
        bad[656..664].copy_from_slice(&lba.to_le_bytes());
        let mut d = MemoryDisk::default();
        assert_eq!(
            run(&mut d, &bad, big_device()),
            Outcome::Refused("record-range")
        );
        assert_eq!(
            installer::token(&mut d, &bad, &big_device()),
            Err("record-range")
        );
    }
    assert_eq!(
        run(&mut MemoryDisk::default(), &big_payload(), big_device()),
        Outcome::Installed
    );
}

fn overwrite(d: &mut MemoryDisk, p: &[u8], dev: Device<'_>) -> Outcome {
    let token = installer::token(d, p, &dev).unwrap();
    install(d, p, dev, Consent::Overwrite(token))
}

/// A disk holding an older install: bytes in the MBR, primary GPT, ESP, state
/// partition, the unallocated span and the backup GPT.
fn used_disk() -> MemoryDisk {
    let mut d = MemoryDisk::default();
    for lba in [
        0,
        1,
        2,
        2048,
        264_192,
        installer::ABSD_FIRST + 77,
        installer::ABSD_END - 1,
        installer::ABSD_END,
        BIG - 34,
        BIG - 33,
        BIG - 1,
    ] {
        d.data.insert(lba, [0xa5; 512]);
    }
    d
}

#[test]
fn token_covers_identity_head_tail_and_payload_only() {
    let p = big_payload();
    let base = installer::token(&mut used_disk(), &p, &big_device()).unwrap();
    assert_eq!(
        installer::token(&mut used_disk(), &p, &big_device()).unwrap(),
        base
    );
    let changed = |lba: u64| {
        let mut d = used_disk();
        d.data.insert(lba, [0x11; 512]);
        installer::token(&mut d, &p, &big_device()).unwrap()
    };
    // The covered regions: LBA 0..2048 and the last 33 sectors.
    for lba in [0, 1, 33, 2047, BIG - 33, BIG - 1] {
        assert_ne!(changed(lba), base, "lba {lba}");
    }
    // Erased but not hashed (the ESP and state partition), and never written
    // (the unallocated span): the token does not read them.
    for lba in [2048, installer::ABSD_FIRST, installer::ABSD_END, BIG - 34] {
        assert_eq!(changed(lba), base, "lba {lba}");
    }
    let mut other = p.clone();
    other[200] ^= 1;
    assert_ne!(
        installer::token(&mut used_disk(), &other, &big_device()).unwrap(),
        base
    );
}

#[test]
fn token_refuses_a_payload_that_does_not_fit_the_disk() {
    let p = big_payload();
    for dev in [
        Device {
            serial: b"other",
            ..big_device()
        },
        Device {
            model: b"other",
            ..big_device()
        },
        Device {
            sectors: big_device().sectors + 1,
            ..big_device()
        },
        Device {
            unique: false,
            ..big_device()
        },
        Device {
            writable: false,
            ..big_device()
        },
    ] {
        let mut d = used_disk();
        assert_eq!(installer::token(&mut d, &p, &dev), Err("disk-identity"));
    }
}

#[test]
fn overwrite_with_a_wrong_or_stale_token_writes_nothing() {
    let p = big_payload();
    let mut d = used_disk();
    let token = installer::token(&mut d, &p, &big_device()).unwrap();
    assert_eq!(
        install(&mut d, &p, big_device(), Consent::Overwrite(token ^ 1)),
        Outcome::Refused("token")
    );
    // The disk changed after the inspect boot: the token is stale.
    d.data.insert(5, [0x22; 512]);
    let before = d.data.clone();
    assert_eq!(
        install(&mut d, &p, big_device(), Consent::Overwrite(token)),
        Outcome::Refused("token")
    );
    assert_eq!((d.writes, d.flushes), (0, 0));
    assert_eq!(d.data, before);
}

#[test]
fn overwrite_reidentifies_before_the_first_write() {
    let p = big_payload();
    let mut d = used_disk();
    let token = installer::token(&mut d, &p, &big_device()).unwrap();
    d.swapped = true;
    assert_eq!(
        install(&mut d, &p, big_device(), Consent::Overwrite(token)),
        Outcome::Refused("reidentify")
    );
    assert_eq!((d.writes, d.reidentified), (0, 1));
}

#[test]
fn a_blank_consent_never_overwrites_and_a_token_never_needs_blank() {
    let p = big_payload();
    let mut d = used_disk();
    assert_eq!(run(&mut d, &p, big_device()), Outcome::Refused("not-blank"));
    assert_eq!(d.writes, 0);
    // The overwrite policy does not consult the blank rule or reidentify-less paths.
    assert_eq!(overwrite(&mut d, &p, big_device()), Outcome::Installed);
    assert_eq!(
        overwrite(&mut MemoryDisk::default(), &p, big_device()),
        Outcome::Installed
    );
}

#[test]
fn overwrite_erases_both_install_regions_and_keeps_the_unallocated_span() {
    let p = big_payload();
    let mut d = used_disk();
    assert_eq!(overwrite(&mut d, &p, big_device()), Outcome::Installed);
    // LBA 0 is the first write: the old install stops booting first.
    assert_eq!(d.write_order[0], 0);
    // Erase flush, then the two commit flushes.
    assert_eq!(d.flushes, 3);
    let mut want = BTreeMap::new();
    for lba in [0, BIG - 1] {
        want.insert(lba, [0x5a; 512]);
    }
    for lba in [installer::ABSD_END, BIG - 34] {
        want.insert(lba, [0xa5; 512]);
    }
    assert_eq!(d.data, want);
    // The commit order after the erase is the blank policy's.
    let erase = (installer::ABSD_END / 8 + 5) as usize;
    assert_eq!(&d.write_order[erase..], [BIG - 1, 0]);
}

#[test]
fn erase_failures_are_incomplete_not_refused() {
    let p = big_payload();
    let mut d = MemoryDisk {
        fail_write_after: Some(3),
        ..used_disk()
    };
    assert_eq!(
        overwrite(&mut d, &p, big_device()),
        Outcome::Incomplete("erase")
    );
    let mut d = MemoryDisk {
        fail_flush_after: Some(0),
        ..used_disk()
    };
    assert_eq!(
        overwrite(&mut d, &p, big_device()),
        Outcome::Incomplete("erase-flush")
    );
    let mut d = MemoryDisk {
        corrupt_readback: true,
        ..used_disk()
    };
    assert_eq!(
        overwrite(&mut d, &p, big_device()),
        Outcome::Incomplete("readback")
    );
}

#[test]
fn a_served_payload_may_fill_the_state_partition() {
    let mut p = big_payload();
    // Insert state-partition records between the head and tail records.
    let tail = p.split_off(128 + 16 + 512);
    for lba in [installer::ABSD_FIRST, installer::ABSD_END - 8] {
        p.extend_from_slice(&lba.to_le_bytes());
        p.extend_from_slice(&4096u32.to_le_bytes());
        p.extend_from_slice(&[0; 4]);
        p.extend_from_slice(&[0x3c; 4096]);
    }
    p.extend_from_slice(&tail);
    p[16..20].copy_from_slice(&4u32.to_le_bytes());
    let mut d = used_disk();
    assert_eq!(overwrite(&mut d, &p, big_device()), Outcome::Installed);
    for lba in installer::ABSD_FIRST..installer::ABSD_FIRST + 8 {
        assert_eq!(d.data[&lba], [0x3c; 512]);
    }
    // The stale sector inside the state partition is gone.
    assert!(!d.data.contains_key(&(installer::ABSD_FIRST + 77)));
}

#[test]
fn payload_serial_reads_only_a_well_formed_header() {
    assert_eq!(
        installer::payload_serial(&big_payload()),
        Some(&b"test"[..])
    );
    let mut bad = big_payload();
    bad[0] ^= 1;
    assert_eq!(installer::payload_serial(&bad), None);
    let mut empty = big_payload();
    empty[20..40].fill(0);
    assert_eq!(installer::payload_serial(&empty), None);
    assert_eq!(installer::payload_serial(&big_payload()[..64]), None);
}

/// Shared with platform scripts/test_native_installer.py: the host mirror
/// (native_installer.token) gives the same tokens for the golden payload.
#[test]
fn shared_token_golden_values_match_the_host_mirror() {
    let p = payload();
    assert_eq!(
        installer::token(&mut MemoryDisk::default(), &p, &device()),
        Ok(0x7340_4ac2)
    );
    let mut d = MemoryDisk::default();
    assert_eq!(run(&mut d, &p, device()), Outcome::Installed);
    assert_eq!(installer::token(&mut d, &p, &device()), Ok(0xb909_168f));
}

// Review of S1 (Codex cross-family): write authority is one continuous link
// session. A disk swapped on the same port after the token check gets nothing.

#[test]
fn a_link_change_after_the_token_check_refuses_before_any_write() {
    let p = big_payload();
    let mut probe = used_disk();
    let token = installer::token(&mut probe, &p, &big_device()).unwrap();
    // The reads the token takes: the link drops on the last of them.
    let token_reads = probe.reads;
    let mut d = MemoryDisk {
        link_drop_after_reads: Some(token_reads - 1),
        ..used_disk()
    };
    assert_eq!(
        install(&mut d, &p, big_device(), Consent::Overwrite(token)),
        Outcome::Refused("token-read")
    );
    assert_eq!((d.writes, d.flushes), (0, 0));
    // Latched after the last token read: the session check refuses.
    let mut d = MemoryDisk {
        link_drop_after_reads: Some(token_reads),
        ..used_disk()
    };
    assert_eq!(
        install(&mut d, &p, big_device(), Consent::Overwrite(token)),
        Outcome::Refused("link-changed")
    );
    assert_eq!((d.writes, d.refused_writes, d.flushes), (0, 0, 0));
}

#[test]
fn a_link_change_mid_erase_stops_every_later_write() {
    let p = big_payload();
    let mut d = MemoryDisk {
        link_drop_after_writes: Some(100),
        ..used_disk()
    };
    assert_eq!(
        overwrite(&mut d, &p, big_device()),
        Outcome::Incomplete("erase")
    );
    assert_eq!((d.writes, d.refused_writes, d.flushes), (100, 1, 0));
}

#[test]
fn no_established_link_is_no_session_and_no_write() {
    let p = big_payload();
    let mut d = MemoryDisk {
        no_link: true,
        ..used_disk()
    };
    let token = installer::token(&mut used_disk(), &p, &big_device()).unwrap();
    assert_eq!(
        install(&mut d, &p, big_device(), Consent::Overwrite(token)),
        Outcome::Refused("link-session")
    );
    assert_eq!((d.writes, d.reidentified), (0, 0));
}

#[test]
fn hex32_accepts_exactly_eight_lower_case_digits() {
    assert_eq!(installer::hex32(b"0123abcd"), Some(0x0123_abcd));
    assert_eq!(installer::hex32(b"ffffffff"), Some(u32::MAX));
    for bad in [
        &b"TYPETOKEN"[..],
        b"0123ABCD",
        b"0123abc",
        b"0123abcde",
        b"",
        b"0123abc ",
        b"0x23abcd",
        b"-123abcd",
    ] {
        assert_eq!(installer::hex32(bad), None, "{bad:?}");
    }
}

#[test]
fn the_erase_reports_progress_and_its_end() {
    let mut d = used_disk();
    assert_eq!(
        overwrite(&mut d, &big_payload(), big_device()),
        Outcome::Installed
    );
    let total = installer::ABSD_END + 33;
    assert_eq!(d.progress.first(), Some(&(0, total)));
    assert_eq!(d.progress.last(), Some(&(total, total)));
    assert_eq!(
        d.progress.len() as u64,
        installer::ABSD_END / installer::PROGRESS_SECTORS + 2
    );
    assert!(d.progress.windows(2).all(|w| w[0].0 < w[1].0));
}

#[derive(Clone, Copy, Debug)]
enum LossAt {
    AfterOuterPoll,
    DuringTokenRead,
    FirstWriteDoorbell,
    SecondWriteDoorbell,
    AfterWriteSubmission,
    WriteCompletionLost,
    WriteTimedOut,
}

struct ProtectedMemoryDisk {
    disk: MemoryDisk,
    posture: installer::ProtectedPosture,
    loss_at: LossAt,
    live_domain: Option<u16>,
    alarms: usize,
    submitted_writes: usize,
}

impl ProtectedMemoryDisk {
    const DOMAIN: u16 = 4;

    fn check(&mut self) -> Result<(), IoError> {
        self.posture
            .check_submission(true, self.live_domain == Some(Self::DOMAIN), || {
                self.alarms += 1
            })
    }
}

impl Disk for ProtectedMemoryDisk {
    fn read(&mut self, lba: u64, bytes: &mut [u8]) -> Result<(), IoError> {
        self.check()?;
        self.disk.read(lba, bytes)?;
        if matches!(self.loss_at, LossAt::DuringTokenRead) && self.disk.reads == 2 {
            // The unit remains Holding and a different domain is live.
            self.live_domain = Some(Self::DOMAIN + 1);
        }
        Ok(())
    }

    fn write(&mut self, lba: u64, bytes: &[u8]) -> Result<(), IoError> {
        self.check()?;
        if matches!(self.loss_at, LossAt::FirstWriteDoorbell) && self.submitted_writes == 0
            || matches!(self.loss_at, LossAt::SecondWriteDoorbell) && self.submitted_writes == 1
        {
            self.live_domain = None;
        }
        // The same latch decision guards the real adapter and AHCI PxCI.
        self.check()?;
        self.submitted_writes += 1;
        let result = self.disk.write(lba, bytes);
        // The HBA may have written the bytes in both cases. One loses
        // containment while the command is outstanding, the other loses
        // completion even though the domain remains live.
        let result = match self.loss_at {
            LossAt::AfterWriteSubmission => {
                self.live_domain = None;
                result
            }
            LossAt::WriteCompletionLost => Err(IoError::WriteUncertain),
            LossAt::WriteTimedOut => Err(IoError::WriteTimedOut),
            _ => result,
        };
        installer::protected_completion(result, self.check(), true)
    }

    fn flush(&mut self) -> Result<(), IoError> {
        self.check()?;
        self.disk.flush()
    }
}

impl Reidentify for ProtectedMemoryDisk {
    fn begin_session(&mut self) -> Result<bool, IoError> {
        self.check()?;
        self.disk.begin_session()
    }

    fn same_disk(&mut self, device: &Device<'_>) -> Result<bool, IoError> {
        self.check()?;
        self.disk.same_disk(device)
    }

    fn session_intact(&mut self) -> Result<bool, IoError> {
        self.check()?;
        self.disk.session_intact()
    }

    fn progress(&mut self, done: u64, total: u64) {
        self.disk.progress(done, total);
    }
}

#[test]
fn protected_install_refuses_containment_loss_at_command_boundaries() {
    let payload = payload();
    let token = installer::token(&mut MemoryDisk::default(), &payload, &device()).unwrap();
    for (loss_at, expected, writes) in [
        (
            LossAt::AfterOuterPoll,
            Outcome::Refused("containment-lost"),
            0,
        ),
        (
            LossAt::DuringTokenRead,
            Outcome::Refused("containment-lost"),
            0,
        ),
        (
            LossAt::FirstWriteDoorbell,
            Outcome::Refused("containment-lost"),
            0,
        ),
        (
            LossAt::SecondWriteDoorbell,
            Outcome::Incomplete("containment-lost"),
            1,
        ),
    ] {
        let mut target = ProtectedMemoryDisk {
            disk: MemoryDisk {
                fail_write_after: Some(1),
                ..MemoryDisk::default()
            },
            posture: installer::ProtectedPosture::new(Ok(()), true),
            loss_at,
            live_domain: Some(ProtectedMemoryDisk::DOMAIN),
            alarms: 0,
            submitted_writes: 0,
        };
        assert!(!target.posture.observe(true, Some(true)));
        if matches!(loss_at, LossAt::AfterOuterPoll) {
            target.live_domain = None;
        }
        let outcome = install(&mut target, &payload, device(), Consent::Overwrite(token));
        assert_eq!(target.submitted_writes, writes, "{loss_at:?}");
        assert_eq!(outcome, expected, "{loss_at:?}");
        assert_eq!(target.disk.flushes, 0, "{loss_at:?}");
        target.live_domain = Some(ProtectedMemoryDisk::DOMAIN);
        assert_eq!(target.check(), Err(IoError::ContainmentLost));
        assert_eq!(target.alarms, 1);
    }
}

#[test]
fn protected_install_keeps_submitted_writes_uncertain_and_skips_commit() {
    let payload = payload();
    for loss_at in [
        LossAt::AfterWriteSubmission,
        LossAt::WriteCompletionLost,
        LossAt::WriteTimedOut,
    ] {
        let mut target = ProtectedMemoryDisk {
            disk: MemoryDisk::default(),
            posture: installer::ProtectedPosture::new(Ok(()), true),
            loss_at,
            live_domain: Some(ProtectedMemoryDisk::DOMAIN),
            alarms: 0,
            submitted_writes: 0,
        };
        // The first erase may already have changed the target.
        target.disk.data.insert(0, [0x5a; 512]);
        let token = installer::token(&mut target.disk, &payload, &device()).unwrap();
        let outcome = install(&mut target, &payload, device(), Consent::Overwrite(token));
        let Outcome::Uncertain(failure) = outcome else {
            panic!("expected uncertain erase for {loss_at:?}, got {outcome:?}");
        };
        assert_eq!(failure.step, "erase", "{loss_at:?}");
        assert_eq!(failure.timed_out, matches!(loss_at, LossAt::WriteTimedOut));
        assert_eq!(target.submitted_writes, 1, "{loss_at:?}");
        assert_eq!(target.disk.write_order, [0], "{loss_at:?}");
        assert_eq!(target.disk.flushes, 0, "{loss_at:?}");
        assert!(!target.disk.data.contains_key(&0), "{loss_at:?}");
    }
}

#[test]
fn protected_submission_and_domain_withdrawal_are_ordered() {
    use crate::owner_lock::OwnerLock;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    use std::sync::mpsc::sync_channel;

    let fence = OwnerLock::new();
    let live = AtomicBool::new(true);
    let writes = AtomicUsize::new(0);
    let (ready_to_submit, validated) = sync_channel(0);
    let (try_withdrawal, contended) = sync_channel(0);
    let mut posture = installer::ProtectedPosture::new(Ok(()), true);
    std::thread::scope(|scope| {
        let (fence, live) = (&fence, &live);
        scope.spawn(move || {
            validated.recv().unwrap();
            // The releaser tries while the submitter is between the live
            // path check and the doorbell.
            let attempt = fence.try_acquire(1);
            if attempt.is_ok() {
                fence.release(1);
            }
            try_withdrawal.send(attempt).unwrap();
            fence.with(1, || live.store(false, Relaxed));
        });
        fence.with(0, || {
            posture
                .check_submission(true, live.load(Relaxed), || {})
                .unwrap();
            ready_to_submit.send(()).unwrap();
            assert_eq!(contended.recv().unwrap(), Err(0));
            assert!(live.load(Relaxed));
            writes.fetch_add(1, Relaxed);
        });
    });
    // The withdrawal won this ordering. A fresh request must not ring CI.
    let result = fence.with(0, || {
        posture.check_submission(true, live.load(Relaxed), || {})?;
        writes.fetch_add(1, Relaxed);
        Ok(())
    });
    assert_eq!(result, Err(IoError::ContainmentLost));
    assert_eq!(writes.load(Relaxed), 1);
}

fn portable_payload() -> Vec<u8> {
    let mut p = vec![0; 128];
    p[..8].copy_from_slice(b"ABSDINS2");
    p[8..16].copy_from_slice(&(2055u64 * 512 + 16).to_le_bytes());
    p[16..20].copy_from_slice(&2u32.to_le_bytes());
    p[20..28].copy_from_slice(&(2055u64 * 512 + 232).to_le_bytes());
    for lba in [2048u64, installer::ABSD_FIRST] {
        if lba == 2048 {
            p.extend(lba.to_le_bytes());
            p.extend(4096u64.to_le_bytes());
            let mut esp = [0; 4096];
            for off in [0, 6 * 512] {
                // FAT32 boot fields from the portable media recipe.
                esp[off + 11..off + 17].copy_from_slice(&[0, 2, 1, 32, 0, 2]);
                esp[off + 28..off + 32].copy_from_slice(&2048u32.to_le_bytes());
                esp[off + 32..off + 36].copy_from_slice(&524288u32.to_le_bytes());
                esp[off + 50] = 6;
                esp[off + 71..off + 90].copy_from_slice(b"ABSDBOOT   FAT32   ");
                esp[off + 66] = 0x29;
                esp[off + 510..off + 512].copy_from_slice(&[0x55, 0xaa]);
            }
            let sector = &mut esp[7 * 512..];
            sector[..16].copy_from_slice(b"block-partition=");
            sector[16..52].copy_from_slice(&crate::gpt::Guid::ZERO.text());
            sector[52..168].copy_from_slice(b" root-bind=v1.00000000-0000-0000-0000-000000000000.0000000000000000000000000000000000000000000000000000000000000000\n");
            sector[192..241].copy_from_slice(b"search --no-floppy --fs-uuid --set=root 0000-0000");
            p.extend(esp);
            continue;
        }
        p.extend(lba.to_le_bytes());
        p.extend(512u64.to_le_bytes());
        let mut sector = [0; 512];
        sector[..16].copy_from_slice(b"block-partition=");
        sector[16..52].copy_from_slice(&crate::gpt::Guid::ZERO.text());
        p.extend(sector);
    }
    p
}

#[test]
fn portable_install_records_probe_location_only_in_the_new_menu() {
    let mut payload = portable_payload();
    let base = payload
        .windows(16)
        .position(|w| w == b"block-partition=")
        .unwrap();
    payload[base + 167..base + 187].copy_from_slice(b" root-probe=--:--.-\n");
    for (slot, function, transport) in [(0x1e, 5, 0), (0x1e, 5, 1), (32, 0, 0), (0, 8, 1)] {
        let mut disk = MemoryDisk::default();
        let device = Device {
            route: [0xab, slot, function, transport, 1, 0, 0, 0],
            serial: b"MY DISK",
            model: b"New Model",
            sectors: installer::MIN_SECTORS,
            writable: true,
            unique: true,
        };
        let token = installer::token(&mut disk, &payload, &device).unwrap();
        let result = install(&mut disk, &payload, device, Consent::Overwrite(token));
        if slot >= 32 || function >= 8 {
            assert_eq!(result, Outcome::Refused("invalid-controller-location"));
            assert!(disk.data.is_empty());
        } else {
            assert_eq!(result, Outcome::Installed);
            assert_eq!(&disk.data[&2055][167..187], b" root-probe=ab:1e.5\n");
        }
    }
}

#[test]
fn portable_layout_roundtrips_both_tables_and_boot_guid() {
    let payload = portable_payload();
    let mut previous = None;
    for sectors in [
        installer::MIN_SECTORS,
        32 << 21,
        256 << 21,
        2 << 31,
        500118193,
        (4 << 31) + 13,
    ] {
        let mut disk = MemoryDisk::default();
        let device = Device {
            route: [0; 8],
            serial: b"MY SATA",
            model: b"New Model",
            sectors,
            writable: true,
            unique: true,
        };
        let token = installer::token(&mut disk, &payload, &device).unwrap();
        assert_eq!(
            install(&mut disk, &payload, device, Consent::Overwrite(token)),
            Outcome::Installed
        );
        let guid = crate::gpt::Guid::parse(&disk.data[&2055][16..52]).unwrap();
        assert_ne!(guid, crate::gpt::Guid::ZERO);
        let header = crate::gpt::header::<()>(&disk.data[&1], sectors).unwrap();
        for (source, expected) in [(guid, true), (header.disk_guid, false)] {
            let ids = [Some(installer::BootPartition::Gpt(source))];
            assert_eq!(
                installer::inspect_entries(&mut [0; 4096], header, &ids, |lba, bytes| disk
                    .read(lba, bytes)),
                Ok((Some(2), expected))
            );
        }
        let mut stale = disk.data[&1];
        stale[16] ^= 1;
        let ids = [Some(installer::BootPartition::Gpt(guid))];
        assert!(crate::gpt::header::<()>(&stale, sectors + 100).is_err());
        assert_eq!(
            installer::boot_gpt(&mut [0; 4096], &stale, sectors + 100, &ids, |lba, b| disk
                .read(lba, b)),
            Ok(true)
        );
        stale[72..80].fill(255); // impossible primary, backup at the old end
        assert_eq!(
            installer::boot_gpt(&mut [0; 4096], &stale, sectors + 100, &ids, |lba, b| disk
                .read(lba, b)),
            Ok(true)
        );
        let other = [Some(installer::BootPartition::Gpt(header.disk_guid))];
        assert_eq!(
            installer::boot_gpt(&mut [0; 4096], &stale, sectors + 100, &other, |lba, b| disk
                .read(lba, b)),
            Ok(false)
        );
        assert!(
            installer::boot_gpt(&mut [0; 4096], &stale, sectors, &ids, |_, _| Err(())).is_err()
        );
        assert_ne!(Some(guid), previous);
        previous = Some(guid);
        let root = crate::gpt::locate(sectors, &guid, |lba, bytes| disk.read(lba, bytes)).unwrap();
        assert_eq!(
            (root.first_lba, root.sectors),
            (installer::ABSD_FIRST, 4194304)
        );
        assert_eq!(disk.write_order.last(), Some(&0));
        assert!(
            disk.write_order
                .iter()
                .all(|&l| l < installer::ABSD_END || (sectors - 33..sectors).contains(&l))
        );
    }
}

#[test]
fn portable_refuses_small_ambiguous_swapped_or_prefilled_blank() {
    let p = portable_payload();
    let d = || Device {
        route: [0; 8],
        serial: b"X",
        model: b"Y",
        sectors: installer::MIN_SECTORS,
        writable: true,
        unique: true,
    };
    let mut disk = MemoryDisk::default();
    assert_eq!(
        installer::token(
            &mut disk,
            &p,
            &Device {
                sectors: installer::MIN_SECTORS - 1,
                ..d()
            }
        ),
        Err("disk-too-small")
    );
    assert!(
        installer::token(
            &mut disk,
            &p,
            &Device {
                unique: false,
                ..d()
            }
        )
        .is_err()
    );
    let token = installer::token(&mut disk, &p, &d()).unwrap();
    disk.swapped = true;
    assert_eq!(
        install(&mut disk, &p, d(), Consent::Overwrite(token)),
        Outcome::Refused("reidentify")
    );
    assert_eq!(
        install(&mut disk, &p, d(), Consent::Blank(crate::gpt::crc32(&p))),
        Outcome::Refused("consent")
    );
    assert_eq!(disk.writes, 0);
}

#[test]
fn portable_profile_requires_attendance_and_unique_disk_number() {
    let valid = |line: &str| installer::storage_profile(line.as_bytes().split(|b| *b == 32));
    let words = "native-install dma-contain=storage halt-on-exit install-payload=12345678 install-overwrite=GUIDED";
    assert!(valid(words));
    assert!(valid(&std::format!("{words} install-bios")));
    assert!(!valid(&std::format!("{words} install-bios install-bios")));
    assert!(!valid(&words.replace("GUIDED", "deadbeef")));
    for extra in [
        " ahci-write=foo",
        " install-consent=00000000",
        " block-module",
        " install-overwrite=GUIDED",
        " dma-contain=none",
    ] {
        assert!(!valid(&std::format!("{words}{extra}")));
    }
    assert_eq!(installer::disk_number(b"2", 2), Some(1));
    for bad in [
        "0",
        "1 ",
        "3",
        "02",
        "+1",
        "yes",
        "-1",
        "9999999999999999999999",
    ] {
        assert_eq!(installer::disk_number(bad.as_bytes(), 2), None);
    }
}

#[test]
fn portable_boot_volume_refused_during_token_read() {
    let mut disk = MemoryDisk::default();
    disk.data.entry(64).or_insert([0; 512])[1..6].copy_from_slice(b"CD001");
    assert_eq!(
        installer::token(&mut disk, &portable_payload(), &device()),
        Err("installer-media")
    );
    assert_eq!(disk.writes, 0);
}

#[test]
fn offer_boundary_drains_deferred_yes_before_consent() {
    use std::cell::RefCell;
    let mut keyboard = b"yes\n".iter().copied();
    let console = RefCell::new(Vec::new());
    installer::discard_offer_input(
        || {
            if let Some(key) = keyboard.next() {
                console.borrow_mut().push(key);
            }
        },
        || console.borrow_mut().clear(),
    );
    console.borrow_mut().extend(keyboard);
    assert!(console.borrow().is_empty());
}

#[test]
fn offer_boundary_failed_stop_never_powers_off() {
    use crate::serial_tx::{exit_plan, stopped_exit_code};
    assert_eq!(stopped_exit_code(0, true), 0);
    assert_eq!(stopped_exit_code(3, false), 3);
    assert!(!exit_plan(stopped_exit_code(0, false), false).power_off);
}

#[test]
fn portable_boot_partition_only_subtracts_disks() {
    use installer::BootPartition;
    let line = "native-install dma-contain=storage halt-on-exit install-payload=12345678 install-overwrite=GUIDED";
    let valid = |s: &str| installer::storage_profile(s.as_bytes().split(|b| *b == 32));
    let uuid = "abcdefff-1234-5678-1234-56789abcdef0";
    for id in [uuid, "89abcdef-02"] {
        assert!(valid(&std::format!("{line} install-source={id}")));
        assert!(!valid(&std::format!(
            "{line} install-source={id} install-source={id}"
        )));
    }
    for id in [
        "hd0",
        "abc",
        "89abcdef-00",
        "00000000-0000-0000-0000-000000000000",
    ] {
        assert!(!valid(&std::format!("{line} install-source={id}")));
    }
    let g = BootPartition::parse(uuid.as_bytes()).unwrap();
    let mut e = [0; 128];
    e[16..32].copy_from_slice(&crate::gpt::Guid::parse(uuid.as_bytes()).unwrap().0);
    assert!(g.matches_entry(&e));
    e[16] ^= 1;
    assert!(!g.matches_entry(&e));
    let m = BootPartition::parse(b"89abcdef-02").unwrap();
    let mut sector = [0; 512];
    sector[440..444].copy_from_slice(&0x89abcdefu32.to_le_bytes());
    assert!(m.matches_mbr(&sector));
    sector[441] ^= 1;
    assert!(!m.matches_mbr(&sector));
}

#[test]
fn portable_identity_reports_why_consent_cannot_bind() {
    for bad in [&b"   "[..], b"bad\x1b", b"\xff"] {
        assert!(
            installer::identity_issue(bad, b"Model", 5000000)
                .unwrap()
                .contains("serial")
        );
    }
    assert!(
        installer::identity_issue(b"123", b"  ", 5000000)
            .unwrap()
            .contains("model")
    );
    assert!(installer::identity_issue(b"123", b"M", (1 << 48) + 1).is_some());
    assert_eq!(installer::identity_issue(b"123", b"M", 5000000), None);
}

#[test]
fn installed_storage_discovers_network_without_a_driver_word() {
    let line = "durable=0 net fsd served dma-contain=storage halt-on-exit block-partition=12345678-1234-1234-1234-123456789abc";
    let valid = |line: &str| installer::storage_profile(line.as_bytes().split(|b| *b == 32));
    assert!(valid(line));
    assert!(!valid(&std::format!("{line} net")));
    assert!(!valid(&line.replace(" net ", " ")));
}

// R21: since R20 the platform's physical installed line ends contained
// boots with `acpi-poweroff` (platform scripts/native_installer.py). The
// installed disk halted at its first boot with "The startup settings are
// invalid" because this profile did not know the word.
#[test]
fn installed_storage_line_accepts_acpi_poweroff_once() {
    let line = "durable=0 net fsd served dma-contain=storage halt-on-exit acpi-poweroff block-partition=56a9506f-59ab-4951-b85a-3e54d091b05f";
    let valid = |line: &str| installer::storage_profile(line.as_bytes().split(|b| *b == 32));
    assert!(valid(line));
    assert!(!valid(&std::format!("{line} acpi-poweroff")));
    assert!(!valid(&line.replace("acpi-poweroff", "acpi-foo")));
    let install = "native-install dma-contain=storage halt-on-exit install-payload=12345678 install-overwrite=GUIDED";
    assert!(valid(install));
    assert!(!valid(&std::format!("{install} acpi-poweroff")));
}

#[test]
fn blank_serial_consent_rechecks_the_table_and_link() {
    let mut disk = MemoryDisk::default();
    let p = portable_payload();
    let d = || Device {
        serial: b"",
        ..device()
    };
    let token = installer::token(&mut disk, &p, &d()).unwrap();
    let moved = Device {
        route: [1; 8],
        ..d()
    };
    assert_ne!(installer::token(&mut disk, &p, &moved), Ok(token));
    disk.data.entry(1).or_insert([0; 512])[56] ^= 1;
    assert!(matches!(
        install(&mut disk, &p, d(), Consent::Overwrite(token)),
        Outcome::Refused(_)
    ));
    assert_eq!(disk.writes, 0);
    disk.data.get_mut(&1).unwrap()[56] ^= 1;
    disk.swapped = true;
    assert_eq!(
        install(&mut disk, &p, d(), Consent::Overwrite(token)),
        Outcome::Refused("reidentify")
    );
    assert_eq!(disk.writes, 0);
    disk.swapped = false;
    assert_eq!(
        install(&mut disk, &p, d(), Consent::Overwrite(token)),
        Outcome::Installed
    );
}

#[test]
fn r4_zero_mbr_cannot_identify_unused_space() {
    use installer::BootPartition;
    assert!(!BootPartition::Mbr(0).matches_mbr(&[0; 512]));
    assert!(BootPartition::parse(b"00000000-01").is_none());
    let line = b"native-install dma-contain=storage halt-on-exit install-payload=12345678 install-overwrite=GUIDED install-source=00000000-01";
    assert!(installer::storage_profile(line.split(|b| *b == 32)));
}

#[test]
fn guided_setup_includes_single_disk_and_optional_network() {
    assert_eq!(installer::disk_number(b"1", 1), Some(0));
    let mut text = std::string::String::new();
    installer::Setup::default().describe(&mut text).unwrap();
    assert!(text.starts_with("Computer name: absd\n"));
    assert!(text.contains("Network: automatic (DHCP)."));
    assert!(text.contains("offline"));
    assert!(text.contains("number of network bits"));
    assert!(!text.contains("ADDRESS/PREFIX"));
    assert!(!text.contains("part1"));
}

#[test]
fn erase_consent_warns_of_loss_and_explains_unwritten_space() {
    let mut text = std::string::String::new();
    installer::describe_erase(&mut text, installer::MIN_SECTORS).unwrap();
    let loss = "All files and operating systems on this disk will be lost or become unreachable.";
    assert!(text.starts_with(loss), "{text}");
    assert!(text.contains("Check that your firmware can boot from this disk."));
    assert!(text.contains("about 2.4 GB at the start and a small area at the end"));
    assert!(!text.contains("The space between"));
    assert!(text.contains("ABSD will only write to the selected disk."));

    text.clear();
    installer::describe_erase(&mut text, installer::MIN_SECTORS + 1).unwrap();
    assert!(text.starts_with(loss), "{text}");
    assert!(text.contains("Check that your firmware can boot from this disk."));
    assert!(text.contains("ABSD does not write to the space between those areas. Reaching old files there requires recovery tools."));
}

#[test]
fn guided_network_uses_the_settings_and_shows_a_common_example() {
    let mut setup = installer::Setup::default();
    let mut text = std::string::String::new();
    setup.describe(&mut text).unwrap();
    assert!(
        text.contains("your network settings") && text.contains("/24"),
        "{text}"
    );
    let error = setup.edit(b"net 192.0.2.2").unwrap_err();
    assert!(
        error.contains("your network settings") && error.contains("/24"),
        "{error}"
    );
}

#[test]
fn attended_setup_requires_a_complete_verifier_and_writes_only_named_files() {
    let mut p = portable_payload();
    let sector = p.len() - 512;
    p[sector..].fill(0);
    p[sector..sector + 65].fill(b' ');
    let marker = b"# ABSD network setup v1";
    p[sector..sector + marker.len()].copy_from_slice(marker);
    let device = || Device {
        route: [0; 8],
        serial: b"N",
        model: b"M",
        sectors: installer::MIN_SECTORS,
        writable: true,
        unique: true,
    };
    assert_eq!(
        installer::needs_setup(&p, &device()),
        Err("missing-setup-file")
    );
    p[16..20].copy_from_slice(&3u32.to_le_bytes());
    p.extend((installer::ABSD_FIRST + 1).to_le_bytes());
    p.extend(512u64.to_le_bytes());
    let mut login = [0; 512];
    login[..87].fill(b' ');
    let marker = b"# ABSD local setup v1";
    login[..marker.len()].copy_from_slice(marker);
    p.extend(login);
    p[16..20].copy_from_slice(&4u32.to_le_bytes());
    p.extend((installer::ABSD_FIRST + 2).to_le_bytes());
    p.extend(512u64.to_le_bytes());
    let mut host = [0; 512];
    host[..64].fill(b' ');
    let marker = b"# ABSD hostname setup v1";
    host[..marker.len()].copy_from_slice(marker);
    p.extend(host);
    assert_eq!(installer::needs_setup(&p, &device()), Ok(true));
    let mut disk = MemoryDisk::default();
    let token = installer::token(&mut disk, &p, &device()).unwrap();
    assert_eq!(
        install(&mut disk, &p, device(), Consent::Overwrite(token)),
        Outcome::Refused("local-enrollment-required")
    );
    assert_eq!(disk.writes, 0);
    let mut setup = installer::Setup::default();
    for cmd in [
        "hostname abcdefghijklmnopqrstuvw",
        "hostname -bad",
        "hostname bad.",
        "hostname bad_name",
        "hostname a..b",
        "net 127.0.0.1/24",
        "net 10.0.0.0/24",
        "part2 0000000000000000",
        "part1 123",
        "gateway 172.28.0.1",
    ] {
        assert!(setup.edit(cmd.as_bytes()).is_err());
    }
    setup.edit(b"hostname lab-1.home").unwrap();
    assert!(setup.edit(b"hostname no!").is_err());
    setup.edit(b"net 172.28.8.44/20").unwrap();
    assert!(setup.edit(b"gateway 172.30.0.1").is_err());
    setup.edit(b"gateway 172.28.0.1").unwrap();
    for part in 1..=4 {
        setup
            .edit(std::format!("part{part} 000000000000000{part}").as_bytes())
            .unwrap();
    }
    assert_eq!(
        installer::install_with_setup(
            &mut disk,
            &p,
            device(),
            Consent::Overwrite(token),
            &setup,
            Some(crate::survey_facts::PortableLoader::Efi64),
            draw
        ),
        Outcome::Installed
    );
    let state = &disk.data[&installer::ABSD_FIRST];
    assert!(state.starts_with(b"address 172.28.8.44\nprefix 20\ngateway 172.28.0.1\n"));
    assert_eq!(&state[65..], &[0; 447]);
    let host = &disk.data[&(installer::ABSD_FIRST + 2)];
    assert!(host.starts_with(b"lab-1.home "));
    assert_eq!(host[63], b'\n');
    let enrolled = &disk.data[&(installer::ABSD_FIRST + 1)];
    assert!(enrolled.starts_with(b"ABSD-LOCAL-1 operator 0000000000000001"));
    assert_eq!(&enrolled[70..87], b"0000000000000004\n");
    setup.edit(b"part1 0000000000000001").unwrap();
    assert!(!setup.ready());

    let mut entry = installer::PasswordEntry::default();
    let mut setup = installer::Setup::default();
    let salt = || core::array::from_fn(|i| i as u8);
    let type_hidden = |entry: &mut installer::PasswordEntry, text: &[u8]| {
        for &byte in text {
            assert_eq!(entry.edit(byte), installer::Echo::Byte(b'*'));
        }
    };
    let password = b"example test phrase";
    assert!(entry.cancelled_by(b'\r'));
    entry.interrupt();
    assert!(
        !entry.cancelled_by(b'\r'),
        "dropped bytes must not turn into an empty line"
    );
    assert_eq!(
        entry.submit(&mut setup, salt),
        Err(installer::PASSWORD_INTERRUPTED)
    );
    for bad in [&b"short"[..], &[b' '; 15]] {
        type_hidden(&mut entry, bad);
        assert!(entry.submit(&mut setup, salt).is_err());
    }
    type_hidden(&mut entry, &[b'x'; 128]);
    assert_eq!(entry.edit(b'x'), installer::Echo::None);
    assert!(entry.submit(&mut setup, salt).is_err());
    for invalid in [true, false] {
        type_hidden(&mut entry, password);
        assert_eq!(entry.submit(&mut setup, salt), Ok(false));
        type_hidden(&mut entry, password);
        if invalid {
            entry.interrupt();
        } else {
            entry.edit(8);
        }
        assert!(entry.submit(&mut setup, salt).is_err());
        assert!(!setup.ready());
    }
    type_hidden(&mut entry, password);
    assert_eq!(entry.submit(&mut setup, salt), Ok(false));
    type_hidden(&mut entry, b"mistyped");
    assert_eq!(entry.masked_len(), 8);
    assert!(entry.cancelled_by(27));
    assert!(!entry.cancelled_by(b'\r'));
    assert!(!entry.clear());
    assert!(entry.cancelled_by(b'\r'));
    assert_eq!(entry.prompt(), "Type the password again: ");
    entry.interrupt();
    assert!(entry.clear());
    assert!(entry.cancelled_by(b'\n'));
    assert!(entry.prompt().starts_with("Choose a password"));
    let mut label = std::string::String::new();
    installer::disk_label(
        &mut label,
        2,
        &Device {
            sectors: 976_562_500,
            ..device()
        },
    )
    .unwrap();
    assert_eq!(label, "disk 2: M, 500 GB (serial N).\n");
    label.clear();
    installer::disk_label(
        &mut label,
        1,
        &Device {
            sectors: 3_906_250_000,
            ..device()
        },
    )
    .unwrap();
    assert!(label.contains("2 TB"));
    assert_ne!(
        installer::password_salt(&device(), [1; 4], 0, || None),
        installer::password_salt(&device(), [2; 4], 0, || None)
    );
    type_hidden(&mut entry, password);
    assert_eq!(entry.submit(&mut setup, salt), Ok(false));
    type_hidden(&mut entry, password);
    assert_eq!(entry.submit(&mut setup, salt), Ok(true));
    let mut disk = MemoryDisk::default();
    assert_eq!(
        installer::install_with_setup(
            &mut disk,
            &p,
            device(),
            Consent::Overwrite(token),
            &setup,
            Some(crate::survey_facts::PortableLoader::Efi64),
            draw
        ),
        Outcome::Installed
    );
    let network = &disk.data[&installer::ABSD_FIRST];
    assert!(network.starts_with(b"mode dhcp\n"));
    assert_eq!(&network[10..65], &[b' '; 55]);
    assert_eq!(&network[65..], &[0; 447]);
    // Python hashlib.pbkdf2_hmac('sha256', password, bytes(range(16)), 600000).
    let host = &disk.data[&(installer::ABSD_FIRST + 2)];
    assert!(host.starts_with(b"absd "));
    assert_eq!(host[63], b'\n');
    let enrolled = &disk.data[&(installer::ABSD_FIRST + 1)];
    assert_eq!(
        &enrolled[..87],
        b"ABSD-LOCAL-2 operator AAECAwQFBgcICQoLDA0OD7Py+YmSlQkKtWycY0glMZvaElzVdPZs53U6MSRkL+GN\n"
    );
    assert_eq!(&enrolled[87..], &[0; 425]);

    setup.edit(b"offline").unwrap();
    let mut disk = MemoryDisk::default();
    assert_eq!(
        installer::install_with_setup(
            &mut disk,
            &p,
            device(),
            Consent::Overwrite(token),
            &setup,
            Some(crate::survey_facts::PortableLoader::Efi64),
            draw
        ),
        Outcome::Installed
    );
    assert!(disk.data[&installer::ABSD_FIRST].starts_with(b"# Network off\n"));
}

#[test]
fn reinstall_changes_disk_esp_root_and_loader_together() {
    let p = portable_payload();
    let mut disk = MemoryDisk::default();
    let mut previous = None;
    for _ in 0..2 {
        let token = installer::token(&mut disk, &p, &device()).unwrap();
        assert_eq!(
            install(&mut disk, &p, device(), Consent::Overwrite(token)),
            Outcome::Installed
        );
        let ids = [
            &disk.data[&1][56..72],
            &disk.data[&2][16..32],
            &disk.data[&2][144..160],
        ]
        .map(|s| <[u8; 16]>::try_from(s).unwrap());
        let fat = u32::from_le_bytes(disk.data[&2048][67..71].try_into().unwrap());
        for id in ids {
            assert_eq!(id[7] >> 4, 4);
            assert_eq!(id[8] >> 6, 2);
        }
        assert_eq!(ids[1][..4], fat.to_le_bytes());
        assert_eq!(disk.data[&2054][67..71], fat.to_le_bytes());
        let expected = std::format!("{:04X}-{:04X}", fat >> 16, fat & 0xffff);
        assert_eq!(&disk.data[&2055][232..241], expected.as_bytes());
        let root = crate::gpt::Guid(ids[2]);
        assert_eq!(disk.data[&2055][16..52], root.text());
        assert!(crate::gpt::locate(device().sectors, &root, |lba, b| disk.read(lba, b)).is_ok());
        if let Some((old, serial)) = previous {
            for (a, b) in ids.iter().zip(old) {
                assert_ne!(*a, b);
            }
            assert_ne!(serial, fat);
        }
        previous = Some((ids, fat));
    }
}

#[test]
fn failed_draw_still_installs_and_reinstall_changes_all_names() {
    let mut disk = MemoryDisk::default();
    let p = portable_payload();
    let mut previous = None;
    for result in [None, None, Some(0), Some(u64::MAX), Some(123)] {
        let token = installer::token(&mut disk, &p, &device()).unwrap();
        let outcome = installer::install_with_setup(
            &mut disk,
            &p,
            device(),
            Consent::Overwrite(token),
            &installer::Setup::default(),
            Some(crate::survey_facts::PortableLoader::Efi64),
            || result,
        );
        assert_eq!(outcome, Outcome::Installed);
        assert_eq!(disk.source, Some("tsc-device-hash"));
        let names = [
            &disk.data[&1][56..72],
            &disk.data[&2][16..32],
            &disk.data[&2][144..160],
        ]
        .map(|n| <[u8; 16]>::try_from(n).unwrap());
        if let Some(old) = previous {
            for (a, b) in names.into_iter().zip(old) {
                assert_ne!(a, b);
            }
        }
        previous = Some(names);
    }
}

#[test]
fn bad_esp_refuses_before_erase() {
    let mut disk = MemoryDisk::default();
    let p = portable_payload();
    for byte in [20, 144 + 67, 144 + 6 * 512 + 67, 144 + 7 * 512 + 232] {
        let mut bad = p.clone();
        bad[byte] ^= 1;
        assert!(installer::token(&mut disk, &bad, &device()).is_err());
    }
    assert_eq!(disk.writes, 0);
}

fn bios_payload() -> Vec<u8> {
    let mut p = portable_payload();
    let mut record = vec![0u8; 16 + 1536];
    record[..8].copy_from_slice(&34u64.to_le_bytes());
    record[8..12].copy_from_slice(&1536u32.to_le_bytes());
    let image = &mut record[16..];
    image[0] = 0xeb;
    image[92] = 35;
    image[100] = 0xff;
    image[0x66..0x68].copy_from_slice(&[0x90; 2]);
    image[510..512].copy_from_slice(&[0x55, 0xaa]);
    image[1012] = 36;
    image[1020..1024].copy_from_slice(&[1, 0, 0x20, 8]);
    image[1024] = 42;
    p[16] += 1;
    p.splice(128..128, record);
    p
}

#[test]
fn bios_payload_requires_hard_disk_drive_check() {
    let mut p = bios_payload();
    p[144 + 0x66..144 + 0x68].copy_from_slice(&[0xeb, 5]);
    assert_invalid_bios_template(&p);
}

#[test]
fn bios_payload_requires_zero_blocklist_terminator() {
    for offset in 1000..1012 {
        let mut p = bios_payload();
        p[144 + offset] = 1;
        assert_invalid_bios_template(&p);
    }
}

fn assert_invalid_bios_template(payload: &[u8]) {
    use crate::survey_facts::PortableLoader::{Bios, Efi64};
    let mut disk = MemoryDisk::default();
    let refusal = "bios-loader-template";
    assert_eq!(
        installer::token(&mut disk, payload, &device()),
        Err(refusal)
    );
    for loader in [Bios, Efi64] {
        assert_eq!(
            installer::install_with_setup(
                &mut disk,
                payload,
                device(),
                Consent::Overwrite(0),
                &installer::Setup::default(),
                Some(loader),
                draw,
            ),
            Outcome::Refused(refusal)
        );
    }
    assert_eq!(disk.writes, 0);
}

#[test]
fn bios_payload_short_extent_is_a_media_error_even_on_efi() {
    use crate::survey_facts::PortableLoader::{Bios, Efi64};
    let mut p = bios_payload();
    p[144 + 1020] = 2; // two sectors advertised, only one present
    let mut disk = MemoryDisk::default();
    for loader in [Efi64, Bios] {
        assert_eq!(
            installer::install_with_setup(
                &mut disk,
                &p,
                device(),
                Consent::Overwrite(0),
                &installer::Setup::default(),
                Some(loader),
                draw,
            ),
            Outcome::Refused("bios-loader-truncated")
        );
    }
    assert_eq!(disk.writes, 0);
}

#[test]
fn bios_payload_must_fit_between_gpt_and_esp() {
    let p = bios_payload();
    let mut disk = MemoryDisk::default();
    assert!(installer::token(&mut disk, &p, &device()).is_ok());
    for offset in [92, 100, 510, 1012, 1020, 1021, 1022] {
        let mut damaged = p.clone();
        damaged[144 + offset] ^= 8;
        assert!(installer::token(&mut disk, &damaged, &device()).is_err());
    }
    assert_eq!(disk.writes, 0);

    use crate::survey_facts::PortableLoader::{Bios, Efi64};
    let run = |disk: &mut MemoryDisk, payload: &[u8], loader| {
        let token = installer::token(disk, payload, &device()).unwrap();
        installer::install_with_setup(
            disk,
            payload,
            device(),
            Consent::Overwrite(token),
            &installer::Setup::default(),
            Some(loader),
            draw,
        )
    };
    assert_eq!(
        run(&mut disk, &portable_payload(), Bios),
        Outcome::Refused("uefi64-required")
    );
    assert_eq!(disk.writes, 0);
    assert_eq!(run(&mut disk, &p, Bios), Outcome::Installed);
    assert_eq!(&disk.data[&0][..440], &p[144..584]);
    assert_eq!(disk.data[&0][450], 0xee);
    assert_eq!(disk.data[&36][0], 42);
    assert_eq!(&disk.data[&2][256..272], b"Hah!IdontNeedEFI");
    assert_eq!(disk.data[&2], disk.data[&(installer::MIN_SECTORS - 33)]);
    assert_eq!(disk.write_order.last(), Some(&0));
    // A failed core transfer cannot publish a valid boot sector.
    let mut failed = MemoryDisk {
        fail_write_after: Some(disk.write_order.iter().position(|&lba| lba == 34).unwrap()),
        ..MemoryDisk::default()
    };
    assert_eq!(run(&mut failed, &p, Bios), Outcome::Incomplete("write"));
    assert!(!failed.data.contains_key(&0));
    assert_eq!(run(&mut disk, &p, Efi64), Outcome::Installed);
    assert_eq!(&disk.data[&0][..440], &[0; 440]);
    assert_eq!(&disk.data[&2][256..384], &[0; 128]);
    assert!(!disk.data.contains_key(&36));
}

#[test]
fn password_cancel_preserves_network_and_names_the_retry() {
    let mut setup = installer::Setup::default();
    setup.edit(b"net 192.0.2.18/24").unwrap();
    setup.edit(b"gateway 192.0.2.1").unwrap();
    let hint = setup.cancel_password(false);
    let mut summary = std::string::String::new();
    setup.describe(&mut summary).unwrap();
    assert!(summary.ends_with("Network: 192.0.2.18/24, gateway 192.0.2.1.\n"));
    assert!(hint.contains("Type install to set the password again"));
    assert!(!setup.ready());
    setup.edit(b"offline").unwrap();
    assert!(
        setup
            .cancel_password(true)
            .contains("Type install to choose a disk again")
    );
    summary.clear();
    setup.describe(&mut summary).unwrap();
    assert!(summary.contains("Network: off."));
    setup.edit(b"net dhcp").unwrap();
    assert!(setup.edit(b"gateway 192.0.2.1").is_err());
    summary.clear();
    setup.describe(&mut summary).unwrap();
    assert!(summary.contains("Network: automatic (DHCP)."));
}

#[test]
fn password_serial_keys_switch_cursor_modes_without_changing_either_entry() {
    use crate::console_input::Source::Serial;
    let mut entry = installer::PasswordEntry::default();
    let mut setup = installer::Setup::default();
    for second in [false, true] {
        for &b in b"an example phrase" {
            assert_eq!(
                entry.poll_key(Some((Serial, b)), None, 0),
                Some((Serial, b))
            );
            assert_eq!(entry.edit(b), installer::Echo::Byte(b'*'));
        }
        for seq in [
            b"\x1b[A".as_slice(),
            b"\x1bOD",
            b"\x1bOP",
            b"\x1b[1;5C",
            b"\x1b[24~",
            b"\x1b[[A",
            b"\x1b[B",
        ] {
            for (i, &byte) in seq.iter().enumerate() {
                assert_eq!(entry.poll_key(Some((Serial, byte)), None, i as u64), None);
                assert_eq!(entry.poll_key(None, None, i as u64 + 1), None);
            }
        }
        assert_eq!(entry.masked_len(), 17);
        assert_eq!(
            entry.poll_key(Some((Serial, b'\r')), None, 100),
            Some((Serial, b'\r'))
        );
        assert_eq!(entry.submit(&mut setup, || [0; 16]), Ok(second));
    }
    assert!(setup.ready());
}

#[test]
fn password_serial_cr_padding_only_at_same_source_boundary() {
    use crate::console_input::Source::{Keyboard, Serial};
    let mut entry = installer::PasswordEntry::default();
    let nul = Some((Serial, 0));
    assert_eq!(entry.poll_key(nul, Some(Serial), 0), None);
    assert_eq!(entry.poll_key(nul, Some(Keyboard), 0), nul);
    assert_eq!(entry.poll_key(nul, None, 0), nul);
    entry.edit(0);
    assert!(!entry.cancelled_by(b'\r'));
    let mut command = installer::ConsoleLine::default();
    command.edit(0);
    assert_eq!(command.command(), None);
}

#[test]
fn password_escape_expires_only_on_serial_and_cannot_cross_modes() {
    use crate::console_input::Source::{Keyboard, Serial, Usb};
    let mut entry = installer::PasswordEntry::default();
    let esc = Some((Serial, 27));
    assert_eq!(entry.poll_key(esc, None, u64::MAX - 50), None);
    assert_eq!(entry.poll_key(None, None, 0), None);
    assert_eq!(entry.poll_key(None, None, 60), esc);
    assert!(entry.cancelled_by(27));
    for local in [Keyboard, Usb(0)] {
        let key = Some((local, 27));
        assert_eq!(entry.poll_key(key, None, 0), key);
    }
    assert_eq!(entry.poll_key(esc, None, 10), None);
    assert_eq!(entry.poll_key(Some((Serial, b'[')), None, 11), None);
    assert_eq!(entry.poll_key(None, None, 200), None);
    assert!(!entry.cancelled_by(b'\r'));
    assert!(entry.clear());
    let key = Some((Serial, b'A'));
    assert_eq!(entry.poll_key(key, None, 210), key);
    assert!(entry.cancelled_by(b'\r'));
}

#[test]
fn portable_requires_one_complete_binding_before_erase() {
    let p = portable_payload();
    let base = 128 + 16 + 7 * 512;
    for i in [52, 53, 63, 66, 102, 166, 167, 300] {
        let mut broken = p.clone();
        if i == 300 {
            broken.copy_within(base + 52..base + 168, base + 300);
        } else {
            broken[base + i] = b'X';
        }
        let mut disk = MemoryDisk::default();
        assert!(installer::token(&mut disk, &broken, &device()).is_err());
        assert_eq!(disk.writes, 0);
    }
}

#[test]
fn legacy_nvme_hint_is_closed() {
    let valid = |suffix: &str| {
        installer::storage_profile(std::format!("durable=0 net fsd served dma-contain=storage halt-on-exit block-partition=abcdefff-1234-5678-1234-56789abcdef0 {suffix}").as_bytes().split(|b| *b==32))
    };
    assert!(valid("nvme-write=412042"));
    for bad in [
        "nvme-write=",
        "nvme-write=0",
        "nvme-write=00",
        "nvme-write=xx",
        "nvme-write=41 nvme-write=42",
    ] {
        assert!(!valid(bad));
    }
}

#[test]
fn portable_binding_is_closed_and_optional() {
    let root = "block-partition=abcdefff-1234-5678-1234-56789abcdef0";
    let line = std::format!("durable=0 net fsd served dma-contain=storage halt-on-exit {root}");
    let word = "root-bind=v1.03020100-0504-0706-0809-0a0b0c0d0e0f.f9173aa888921022f0cd0e39821d81b9a1fffb0434a39958892f54910defd56c";
    let valid = |text: &str| installer::storage_profile(text.as_bytes().split(|&b| b == b' '));
    assert!(valid(&line));
    assert!(valid(&std::format!("{line} {word}")));
    for bad in [
        std::format!("{word} {word}"),
        std::format!("{word} {root}"),
        std::format!("{word} nvme-write=41"),
        std::format!("{word}0"),
        word[..word.len() - 1].into(),
        word.replace("v1.", "v2."),
        word.replace("f917", "F917"),
        word.replace(
            "03020100-0504-0706-0809-0a0b0c0d0e0f",
            "00000000-0000-0000-0000-000000000000",
        ),
        std::format!("{}{}", &word[..50], "0".repeat(64)),
    ] {
        assert!(!valid(&std::format!("{line} {bad}")), "{bad}");
    }
    assert!(!valid(&std::format!(
        "native-install dma-contain=storage halt-on-exit install-payload=12345678 install-overwrite=GUIDED {word}"
    )));
}

const INTERRUPTED: &str = "  An ABSD installation on this disk did not finish.\n  Installing again will erase it and start over.\n";
const UNKNOWN: &str = "  No disk layout found.\n";

fn installed_image(sectors: u64, loader: crate::survey_facts::PortableLoader) -> MemoryDisk {
    let mut disk = MemoryDisk::default();
    let mut p = bios_payload();
    // Extend the final state record to a full eight-sector command.
    let length = p.len() - 512 - 8;
    p[length..length + 4].copy_from_slice(&4096u32.to_le_bytes());
    p.resize(p.len() + 7 * 512, 0xa5);
    let dev = Device {
        sectors,
        ..device()
    };
    let token = installer::token(&mut disk, &p, &dev).unwrap();
    assert_eq!(
        installer::install_with_setup(
            &mut disk,
            &p,
            dev,
            Consent::Overwrite(token),
            &installer::Setup::default(),
            Some(loader),
            draw
        ),
        Outcome::Installed
    );
    disk
}

#[test]
fn interrupted_install_listing_at_each_erase_sector() {
    use crate::survey_facts::PortableLoader::{Bios, Efi64};
    for (n, loader) in [(installer::MIN_SECTORS, Efi64), (500118193, Bios)] {
        let old = installed_image(n, loader);
        let mut cut = MemoryDisk {
            data: old.data,
            ..MemoryDisk::default()
        };
        let tail = n - installer::TOKEN_TAIL;
        let mut erased = 0;
        let mut actual = listing(&mut cut, n);
        assert!(actual.starts_with("  Existing partition entries:"));
        for (start, len) in old.write_order.into_iter().zip(old.write_sectors) {
            assert_eq!(
                start,
                if erased < installer::ABSD_END {
                    erased
                } else {
                    n - (installer::MIN_SECTORS - erased)
                }
            );
            for offset in 0..len {
                let lba = start + offset as u64;
                // Reuse the previous listing only for byte-identical images:
                // most of the erase writes zeros over sparse zeros.
                if cut.data.remove(&lba).is_some() {
                    actual = listing(&mut cut, n);
                }
                // Even after 2048 is erased, 2054 and the backup survive.
                // Erasing tail+0 loses the last ABSD entry. The remaining
                // GPT header alone is generic through the last erase write.
                let expected = if lba < tail { INTERRUPTED } else { UNKNOWN };
                assert_eq!(actual, expected, "erase {start} + {offset}");
                erased += 1;
            }
            if erased == installer::MIN_SECTORS {
                break;
            }
        }
        assert_eq!(erased, installer::MIN_SECTORS);
        assert!(cut.data.is_empty());
    }
}

#[test]
fn interrupted_install_listing_at_each_layout_sector() {
    use crate::survey_facts::PortableLoader::{Bios, Efi64};
    for (n, loader, count) in [(installer::MIN_SECTORS, Efi64, 2), (500118193, Bios, 3)] {
        let disk = installed_image(n, loader);
        let mut cut = MemoryDisk::default();
        assert_eq!(listing(&mut cut, n), UNKNOWN);
        let sections = std::format!("  Existing partition entries: {count}.\n");
        let erase = disk
            .write_order
            .iter()
            .position(|&lba| lba == n - 1)
            .unwrap()
            + 1;
        let mut order = vec![2048, installer::ABSD_FIRST, n - 33, n - 1, 2, 1, 0];
        if loader == Bios {
            order.insert(0, 34);
        }
        assert_eq!(disk.write_order[erase..], order);

        // Post-erase runs do not overlap. Replay their actual bytes and
        // lengths, including the cut at 2048+0 before 2054 is written.
        for (&start, &len) in disk.write_order[erase..]
            .iter()
            .zip(&disk.write_sectors[erase..])
        {
            for offset in 0..len {
                let lba = start + offset as u64;
                if let Some(&sector) = disk.data.get(&lba) {
                    cut.data.insert(lba, sector);
                }
                let expected = match start {
                    34 => UNKNOWN,  // BIOS template and core alone
                    0 => &sections, // protective MBR publishes the layout
                    _ => INTERRUPTED,
                };
                assert_eq!(listing(&mut cut, n), expected, "layout {start} + {offset}");
            }
        }
        assert_eq!(cut.data, disk.data);
    }
}

#[test]
fn interrupted_install_listing_checks_either_fat_copy_against_the_backup() {
    let n = installer::MIN_SECTORS;
    let disk = installed_image(n, crate::survey_facts::PortableLoader::Efi64);
    for lba in [2048, 2054] {
        let mut cut = MemoryDisk::default();
        let mut boot = disk.data[&lba];
        cut.data.insert(lba, boot);
        assert_eq!(listing(&mut cut, n), INTERRUPTED);
        for sector in [n - 33, n - 1] {
            cut.data.insert(sector, disk.data[&sector]);
            assert_eq!(listing(&mut cut, n), INTERRUPTED);
            cut.data.get_mut(&lba).unwrap()[67] ^= 1;
            assert_eq!(listing(&mut cut, n), UNKNOWN);
            cut.data.insert(lba, boot);
        }
        boot[71..82].fill(b' ');
        cut.data.insert(lba, boot);
        assert_eq!(listing(&mut cut, n), UNKNOWN);
        cut.data.retain(|&at, _| at == lba);
        assert_eq!(listing(&mut cut, n), UNKNOWN);
    }
}

#[test]
fn interrupted_install_listing_propagates_backup_errors_despite_conflicting_fat() {
    let n = installer::MIN_SECTORS;
    let mut disk = installed_image(n, crate::survey_facts::PortableLoader::Efi64);
    disk.data.get_mut(&2054).unwrap()[67] ^= 1;
    for fail in [n - 1, n - 33] {
        let mut preview = installer::PartitionPreview::EMPTY;
        let result = installer::disk_summary(
            &mut [0; 4096],
            &[0; 512],
            &[0; 512],
            n,
            &[],
            &mut preview,
            |lba, bytes| {
                if lba == fail {
                    return Err(IoError::Device);
                }
                disk.read(lba, bytes)
            },
        );
        assert!(matches!(result, Err(IoError::Device)), "backup LBA {fail}");
    }
}

#[test]
fn interrupted_install_listing_requires_consistent_absd_identity() {
    use crate::gpt::crc32;
    let n = installer::MIN_SECTORS;
    let mut disk = installed_image(n, crate::survey_facts::PortableLoader::Bios);
    // Make CRC-valid foreign tables. Each differs in only one identity field.
    let original = disk.data.clone();
    for byte in [0, 23, 32, 56, 128, 152, 168, 184, 272, 400] {
        disk.data = original.clone();
        for (table, header) in [(2, 1), (n - 33, n - 1)] {
            disk.data.get_mut(&table).unwrap()[byte] ^= 0x40;
            let mut entries = [0; 16384];
            entries[..512].copy_from_slice(&disk.data[&table]);
            let h = disk.data.get_mut(&header).unwrap();
            h[88..92].copy_from_slice(&crc32(&entries).to_le_bytes());
            h[16..20].fill(0);
            let seal = crc32(&h[..92]);
            h[16..20].copy_from_slice(&seal.to_le_bytes());
        }
        disk.data.remove(&0);
        assert_eq!(listing(&mut disk, n), "  Existing partition entries: 3.\n");
        disk.data.remove(&1);
        disk.data.remove(&2);
        assert_eq!(listing(&mut disk, n), UNKNOWN, "entry byte {byte}");
    }
    disk.data = original;
    disk.data.retain(|&lba, _| lba >= 2048);
    let cut = disk.data.clone();
    for (lba, byte) in [(n - 1, 16), (n - 2, 511), (2, 0), (1, 0), (2054, 67)] {
        disk.data = cut.clone();
        disk.data.entry(lba).or_insert([0; 512])[byte] ^= 1;
        assert_eq!(listing(&mut disk, n), UNKNOWN, "LBA {lba}");
    }
    // A correctly sealed header can carry the wrong entries CRC.
    disk.data = cut.clone();
    let header = disk.data.get_mut(&(n - 1)).unwrap();
    header[88] ^= 1;
    header[16..20].fill(0);
    let seal = crc32(&header[..92]);
    header[16..20].copy_from_slice(&seal.to_le_bytes());
    assert_eq!(listing(&mut disk, n), UNKNOWN);
    // A valid ABSD ESP from a different run cannot complete this backup.
    disk.data = cut.clone();
    for off in [2048, 2054] {
        disk.data.get_mut(&off).unwrap()[67] ^= 1;
    }
    assert_eq!(listing(&mut disk, n), UNKNOWN);
    disk.data = cut;
    let mut mbr = [0; 512];
    mbr[450] = 0x83;
    mbr[510..].copy_from_slice(&[85, 170]);
    disk.data.insert(0, mbr);
    assert_eq!(listing(&mut disk, n), "  Existing partition entries: 1.\n");
    disk.data.remove(&0);
    assert_eq!(listing(&mut disk, n), INTERRUPTED); // witnessed cut
    let mut retry = MemoryDisk {
        data: disk.data.clone(),
        ..MemoryDisk::default()
    };
    let payload = portable_payload();
    assert!(matches!(
        install(&mut retry, &payload, device(), Consent::None),
        Outcome::Refused(_)
    ));
    assert_eq!(retry.writes, 0);
    assert_eq!(
        overwrite(&mut retry, &payload, device()),
        Outcome::Installed
    );
    assert_eq!(listing(&mut retry, n), "  Existing partition entries: 2.\n");
    let guid = crate::gpt::Guid::parse(&retry.data[&2055][16..52]).unwrap();
    assert!(crate::gpt::locate(n, &guid, |lba, b| retry.read(lba, b)).is_ok());

    disk.data.retain(|&lba, _| lba < n - 33);
    for off in [2048, 2054] {
        disk.data.get_mut(&off).unwrap()[71..82].fill(b' ');
    }
    assert_eq!(listing(&mut disk, n), UNKNOWN); // ordinary FAT32
}

fn listing(disk: &mut MemoryDisk, sectors: u64) -> std::string::String {
    let mut mbr = [0; 512];
    let mut primary = [0; 512];
    disk.read(0, &mut mbr).unwrap();
    disk.read(1, &mut primary).unwrap();
    let mut preview = installer::PartitionPreview::EMPTY;
    let (summary, boot) = installer::disk_summary(
        &mut [0; 4096],
        &mbr,
        &primary,
        sectors,
        &[],
        &mut preview,
        |lba, bytes| disk.read(lba, bytes),
    )
    .unwrap();
    assert!(!boot);
    std::format!("  {summary}.\n")
}

#[test]
fn guided_installed_smp_uses_the_closed_root_profile() {
    use crate::operator_policy::admit;
    let line = "durable=0 net fsd served dma-contain=storage halt-on-exit acpi-poweroff smp-operator=auto block-partition=abcdefff-1234-5678-1234-56789abcdef0 root-bind=v1.03020100-0504-0706-0809-0a0b0c0d0e0f.f9173aa888921022f0cd0e39821d81b9a1fffb0434a39958892f54910defd56c";
    let valid =
        |text: &str| installer::storage_profile(text.split_ascii_whitespace().map(str::as_bytes));
    assert!(valid(line));
    assert_eq!(admit(line.as_bytes(), true, true, false), Ok(true));
    let preferred = std::format!("{line} root-probe=02:03.4");
    assert_eq!(admit(preferred.as_bytes(), true, true, false), Ok(true));
    assert_eq!(
        installer::root_probe(preferred.split_ascii_whitespace().map(str::as_bytes)),
        Some(crate::pci_selection::Function {
            bus: 2,
            device: 3,
            function: 4
        })
    );
    assert_eq!(
        admit(line.as_bytes(), false, true, false),
        Err("build-gate")
    );
    for bad in [
        std::format!("{line} root-probe=00:20.0"),
        std::format!("{line} root-probe=00:00.8"),
        std::format!("{line} root-probe=00:00.0 root-probe=00:00.0"),
        std::format!("{} root-probe=02:03.4", line.split(" root-bind=").next().unwrap()),
        line.replace("auto", "2"),
        line.replace("v1.", "v2."),
        line.replace("net ", ""),
        std::format!("{line} smp-operator=auto"),
        std::format!("{line} nvme-write=41"),
        std::format!("{line} dev-vm"),
        "native-install dma-contain=storage halt-on-exit install-payload=12345678 install-overwrite=GUIDED smp-operator=auto".into(),
    ] {
        assert!(!valid(&bad), "{bad}");
        assert!(admit(bad.as_bytes(), true, true, false).is_err(), "{bad}");
    }
}

// docs/hardware/NO-UART-EVIDENCE.md: the word changes what the screen shows
// and nothing else, so the closed line admits it beside every other check.
#[test]
fn installed_line_accepts_console_diag_once() {
    use crate::operator_policy::admit;
    let line = "durable=0 net fsd served dma-contain=storage halt-on-exit acpi-poweroff smp-operator=auto block-partition=abcdefff-1234-5678-1234-56789abcdef0 root-bind=v1.03020100-0504-0706-0809-0a0b0c0d0e0f.f9173aa888921022f0cd0e39821d81b9a1fffb0434a39958892f54910defd56c";
    let valid =
        |text: &str| installer::storage_profile(text.split_ascii_whitespace().map(str::as_bytes));
    let one_cpu = line.replace("smp-operator=auto ", "");
    for base in [line, one_cpu.as_str()] {
        let safe = std::format!("{base} safe-mode");
        assert!(valid(&safe));
        let rescue = std::format!("{safe} rescue-media");
        assert!(valid(&rescue));
        assert_eq!(
            admit(rescue.as_bytes(), true, true, false),
            Ok(base == line)
        );
        assert!(!valid(&std::format!("{base} rescue-media")));
        assert!(!valid(&std::format!("{rescue} rescue-media")));
        assert!(!valid(&std::format!(
            "{} safe-mode rescue-media",
            base.split(" root-bind=").next().unwrap()
        )));
        assert_eq!(admit(safe.as_bytes(), true, true, false), Ok(base == line));
        assert!(!valid(&std::format!("{safe} safe-mode")));
        assert!(!valid(&std::format!(
            "{} safe-mode",
            base.split(" root-bind=").next().unwrap()
        )));
        let first = base.replacen("durable=0", "durable=0 console-diag", 1);
        let last = std::format!("{base} console-diag");
        for good in [&first, &last] {
            assert!(valid(good), "{good}");
            assert_eq!(
                admit(good.as_bytes(), true, true, false),
                Ok(base == line),
                "{good}"
            );
        }
        for bad in [
            std::format!("{last} console-diag"),
            last.replace("net ", ""),
            last.replace(" halt-on-exit", ""),
            last.replace("dma-contain=storage", "dma-contain=none"),
            last.replace("v1.", "v2."),
            last.replace("console-diag", "console-diag=1"),
            std::format!("{last} dev-vm"),
            std::format!("{last} ahci-write=ANY"),
            std::format!("{last} no-poweroff"),
        ] {
            assert!(!valid(&bad), "{bad}");
        }
    }
    // The installer keeps its own screen.
    assert!(!valid(
        "native-install dma-contain=storage halt-on-exit install-payload=12345678 install-overwrite=GUIDED console-diag"
    ));
}

#[test]
fn picker_names_the_accepted_range_without_defaulting_to_a_disk() {
    for (count, expected) in [
        (0, "No disk is available for installation."),
        (1, "Type 1 and press Enter to select disk 1."),
        (12, "Type a disk number from 1 to 12 and press Enter."),
    ] {
        let mut hint = std::string::String::new();
        installer::disk_hint(&mut hint, count).unwrap();
        assert_eq!(hint.trim(), expected);
        assert_eq!(installer::disk_number(b"", count), None);
        assert_eq!(
            installer::disk_number(b"1", count),
            (count > 0).then_some(0)
        );
    }
}

#[test]
fn disk_selection_grammar_does_not_grant_erase_consent() {
    for cmd in ["1", "install 1", "install disk 1"] {
        let digits = installer::selection_digits(cmd.as_bytes()).unwrap();
        assert_eq!(installer::disk_number(digits, 1), Some(0));
        assert!(installer::console_consent(cmd.as_bytes(), Some(42)).is_err());
    }
    for cmd in [
        "install",
        "install disk",
        "install 1 yes",
        "install install 1",
        "yes",
        "1 ",
        "install 01",
        "install 2",
        "install 0",
        "install SERIAL123",
    ] {
        assert_eq!(
            installer::selection_digits(cmd.as_bytes()).and_then(|d| installer::disk_number(d, 1)),
            None
        );
    }
}

#[test]
fn preview_shows_gpt_only_after_checksum_and_preserves_mbr_slots() {
    let n = installer::MIN_SECTORS;
    let mut disk = installed_image(n, crate::survey_facts::PortableLoader::Efi64);
    let mut mbr = disk.data[&0];
    let primary = disk.data[&1];
    let mut preview = installer::PartitionPreview::EMPTY;
    let mut show = |disk: &mut MemoryDisk, mbr: &[u8; 512], hdr: &[u8; 512]| {
        let (summary, _) = installer::disk_summary(
            &mut [0; 4096],
            mbr,
            hdr,
            n,
            &[],
            &mut preview,
            |lba, bytes| disk.read(lba, bytes),
        )
        .unwrap();
        let mut text = std::string::String::new();
        preview.show(&mut text, summary, n).unwrap();
        text
    };
    let table = show(&mut disk, &mbr, &primary);
    assert!(
        table.contains("Partition 1 EFI system  sectors 2048-526335  256 MiB"),
        "{table}"
    );
    assert!(
        table.contains("Partition 2 ABSD  sectors 526336-4720639  2048 MiB"),
        "{table}"
    );
    disk.data.get_mut(&2).unwrap()[0] ^= 1;
    assert!(show(&mut disk, &mbr, &primary).is_empty());
    mbr[446..510].fill(0);
    mbr[482] = 0x83;
    mbr[486..490].copy_from_slice(&2048u32.to_le_bytes());
    mbr[490..494].copy_from_slice(&4096u32.to_le_bytes());
    assert_eq!(
        show(&mut disk, &mbr, &[0; 512]),
        "    Partition 3 MBR type 83  sectors 2048-6143  2 MiB\n"
    );
}

#[test]
fn installed_port_preference_is_one_unicast_address_only() {
    let base = "durable=0 net fsd served dma-contain=storage halt-on-exit block-partition=12345678-1234-1234-1234-123456789abc";
    let valid = |s: &str| installer::storage_profile(s.as_bytes().split(|b| *b == 32));
    let option = "net-prefer=02:00:10:ab:CD:55";
    assert!(valid(&std::format!("{base} {option}")));
    assert!(!valid(&std::format!("{base} {option} {option}")));
    assert!(!valid(&std::format!(
        "native-install dma-contain=storage halt-on-exit install-payload=12345678 install-overwrite=GUIDED {option}"
    )));
    for bad in [
        "",
        "00:00:00:00:00:00",
        "01:00:00:00:00:01",
        "ff:ff:ff:ff:ff:ff",
        "02:00:00:00:00",
        "02:00:00:00:00:ab:",
        "02-00:00:00:00:ab",
        "02:00:00:00:00:+1",
    ] {
        assert!(!valid(&std::format!("{base} net-prefer={bad}")), "{bad}");
    }
}

#[test]
fn disk_inspection_read_errors_never_yield_a_partial_offer() {
    let n = installer::MIN_SECTORS;
    let mut disk = installed_image(n, crate::survey_facts::PortableLoader::Efi64);
    let mut preview = installer::PartitionPreview::EMPTY;
    let mut inspect = |fail: Option<u64>| {
        installer::inspect_disk(
            &mut [0; 4096],
            n,
            &[Some(installer::BootPartition::Gpt(crate::gpt::Guid(
                [7; 16],
            )))],
            &mut preview,
            |lba, bytes| {
                if Some(lba) == fail {
                    return Err(lba);
                }
                disk.read(lba, bytes).map_err(|_| lba)
            },
        )
    };
    for lba in [installer::ISO_LBA, 0, 1, 2, n - 1] {
        assert_eq!(inspect(Some(lba)).err(), Some(lba));
        assert!(!inspect(None).unwrap().media);
    }
}
