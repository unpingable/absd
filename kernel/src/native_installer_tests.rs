use crate::native_installer::{
    self as installer, Consent, Device, Disk, IoError, Outcome, Reidentify,
};
use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

#[derive(Default)]
struct MemoryDisk {
    data: BTreeMap<u64, [u8; 512]>,
    writes: usize,
    write_order: Vec<u64>,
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
    fn begin_session(&mut self) -> bool {
        self.armed = !self.no_link;
        self.armed
    }
    fn same_disk(&mut self, _device: &Device<'_>) -> bool {
        self.reidentified += 1;
        !self.swapped
    }
    fn session_intact(&mut self) -> bool {
        self.armed && !self.link_dropped()
    }
    fn progress(&mut self, done: u64, total: u64) {
        self.progress.push((done, total));
    }
}
impl Disk for MemoryDisk {
    fn read(&mut self, lba: u64, bytes: &mut [u8]) -> Result<(), IoError> {
        if self.armed && self.link_dropped() {
            return Err(IoError);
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
            return Err(IoError);
        }
        self.writes += 1;
        self.write_order.push(lba);
        if self.fail_write || self.fail_write_after.is_some_and(|n| self.writes > n) {
            return Err(IoError);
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
            Err(IoError)
        } else {
            Ok(())
        }
    }
}
fn device() -> Device<'static> {
    Device {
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
    installer::install(d, p, dev, Consent::Blank(crate::gpt::crc32(p)))
}
#[test]
fn no_consent_is_no_io_or_write() {
    let mut d = MemoryDisk::default();
    assert_eq!(
        installer::install(&mut d, &payload(), device(), Consent::None),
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
        installer::install(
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
    installer::install(d, p, dev, Consent::Overwrite(token))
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
        installer::install(&mut d, &p, big_device(), Consent::Overwrite(token ^ 1)),
        Outcome::Refused("token")
    );
    // The disk changed after the inspect boot: the token is stale.
    d.data.insert(5, [0x22; 512]);
    let before = d.data.clone();
    assert_eq!(
        installer::install(&mut d, &p, big_device(), Consent::Overwrite(token)),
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
        installer::install(&mut d, &p, big_device(), Consent::Overwrite(token)),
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
        installer::install(&mut d, &p, big_device(), Consent::Overwrite(token)),
        Outcome::Refused("token-read")
    );
    assert_eq!((d.writes, d.flushes), (0, 0));
    // Latched after the last token read: the session check refuses.
    let mut d = MemoryDisk {
        link_drop_after_reads: Some(token_reads),
        ..used_disk()
    };
    assert_eq!(
        installer::install(&mut d, &p, big_device(), Consent::Overwrite(token)),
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
        installer::install(&mut d, &p, big_device(), Consent::Overwrite(token)),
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
    assert_eq!(d.progress.last(), Some(&(total, total)));
    assert_eq!(
        d.progress.len() as u64,
        installer::ABSD_END / installer::PROGRESS_SECTORS + 1
    );
    assert!(d.progress.windows(2).all(|w| w[0].0 < w[1].0));
}
