//! Writable entry's durable guard (schema v1, 512 bytes).
//!
//! A fresh image's trusted constructor seeds `Fresh` once. The file is
//! never created, resized, renamed or removed by a running service. Before
//! any other mutation, the service writes the same `Dirty` sector and
//! flushes it, without filesystem metadata writes. Failure at that step
//! permits no other mutation; a delayed dirty write can only make a later
//! boot refuse. A completed same-boot finalizer writes `Clean` last.
//!
//! Missing state is unknown. In particular, absence of the recovery ledger
//! after a failed first startup does not restore first-boot admission.
//!
//! Path (e), operator-authorized resume (`crate::resume`): a serving entry
//! (`Resume::Allowed`) admits a `Dirty` guard whose history is `Failed` or
//! `NotReady` when, and only when, the resume slot holds a record naming
//! exactly this disk's committed state. The guard is left `dirty`; the
//! record is consumed back to `none` as the first device write. Every
//! other entry (`Resume::Never`: the finalizer, enrollment, bounded
//! updates) never consults the slot and refuses as before.

use crate::recovery::{self, Boot, Previous, Refusal};
use crate::resume;
use absd_fs::{Device, Error, Fs, OpenFlags, SECTOR};

/// Trusted native media constructor only. Absence never means pending.
pub const LOCAL_PENDING: &[u8; 87] =
    b"ABSD-LOCAL-2 pending..................................................................\n";
#[cfg(feature = "no-ssh")]
pub const LOCAL_PATH: &[u8] = crate::accounts::LOCAL_LOGIN;
#[cfg(not(feature = "no-ssh"))]
pub const LOCAL_PATH: &[u8] = crate::accounts::LEGACY_LOCAL_LOGIN;

// Keep the first-enrollment family and length invariant across the write.
// The old Saved forms start with "operator" and never enter this family.
// The check covers a mix of two interrupted attempts as well as one tear.
const ENROLLMENT: &[u8; 14] = b"ABSD-LOCAL-2 p";

pub fn local_record(data: &[u8; 48]) -> [u8; 87] {
    use sha2::{Digest, Sha256};
    let mut record = *LOCAL_PENDING;
    record[14..62].copy_from_slice(data);
    record[62..86].copy_from_slice(&Sha256::digest(data)[..24]);
    record
}

pub fn saved_local(bytes: &[u8]) -> Option<&[u8; 48]> {
    let data = bytes.get(14..62)?.try_into().ok()?;
    (bytes == local_record(data)).then_some(data)
}

/// Only a provisioned first-enrollment file can be retried. A checksum
/// detects accidental tears, not malicious offline replacement.
pub fn retry_local(bytes: &[u8]) -> bool {
    bytes.len() == LOCAL_PENDING.len()
        && bytes.starts_with(ENROLLMENT)
        && bytes.ends_with(b"\n")
        && saved_local(bytes).is_none()
}

pub fn enrollment_pending<D: Device>(fs: &mut Fs<D>) -> bool {
    if !fs.stat(LOCAL_PATH).is_ok_and(|a| {
        a.kind == absd_fs::Kind::File && !a.readonly && a.size == LOCAL_PENDING.len() as u64
    }) {
        return false;
    }
    let Ok(h) = fs.open(
        LOCAL_PATH,
        OpenFlags {
            read: true,
            ..OpenFlags::default()
        },
    ) else {
        return false;
    };
    let mut bytes = [0; LOCAL_PENDING.len()];
    let result = fs.read_at(h, 0, &mut bytes);
    fs.close(h).is_ok() && result == Ok(bytes.len()) && retry_local(&bytes)
}

/// The console owner has verified the current password. Bind that proof to
/// the same saved record at publication, without any writable session mount.
/// Like CONFIG this runs synchronously, including the replacing rename.
pub(crate) fn replace_local<D: Device>(fs: &mut Fs<D>, body: &[u8]) -> Result<(), Error> {
    if body.len() != 2 * LOCAL_PENDING.len() {
        return Err(Error::Denied);
    }
    let (expected, next) = body.split_at(LOCAL_PENDING.len());
    let legacy = expected.starts_with(b"ABSD-LOCAL-2 operator ")
        && expected.ends_with(b"\n")
        && expected[22..86]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'));
    if (!legacy && saved_local(expected).is_none()) || saved_local(next).is_none() {
        return Err(Error::Denied);
    }
    if fs.stat(LOCAL_PATH)?.size != expected.len() as u64 {
        return Err(Error::Denied);
    }
    let handle = fs.open(
        LOCAL_PATH,
        OpenFlags {
            read: true,
            ..Default::default()
        },
    )?;
    let mut current = [0; LOCAL_PENDING.len()];
    let read = fs.read_at(handle, 0, &mut current);
    fs.close(handle)?;
    if read? != current.len() || current != expected {
        return Err(Error::Denied);
    }
    fs.replace_file(LOCAL_PATH, next)?;
    fs.sync()
}

pub const PATH: &[u8] = b"/var/recovery.guard";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Fresh,
    Dirty,
    Clean,
}

impl State {
    pub const fn bytes(self) -> [u8; SECTOR] {
        let line: &[u8] = match self {
            Self::Fresh => b"absd-writable v1 fresh\n",
            Self::Dirty => b"absd-writable v1 dirty\n",
            Self::Clean => b"absd-writable v1 clean\n",
        };
        let mut out = [0; SECTOR];
        let mut at = 0;
        while at < line.len() {
            out[at] = line[at];
            at += 1;
        }
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        [Self::Fresh, Self::Dirty, Self::Clean]
            .into_iter()
            .find(|state| bytes == state.bytes())
    }
}

/// Whether an entry may be admitted by an operator's resume record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resume {
    /// The serving file server (either program): the one entry that
    /// consumes a record.
    Allowed,
    /// Serving only, after init's checked local transition and confirmation.
    Local,
    /// The finalizer, enrollment and bounded updates: the slot is not read.
    Never,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub previous: Previous,
    marker: State,
    local: Option<resume::State>,
    // The selected format-2 metadata includes fs_id and sequence. Even
    // two clean disks with the same history need separate assessments.
    image: [u8; 32],
    /// The checked record this entry was admitted by, if any; consumed by
    /// [`begin`].
    resume: Option<resume::Record>,
}

impl Admission {
    /// The resume record this entry was admitted by, if any.
    pub fn resumed(&self) -> Option<&resume::Record> {
        self.resume.as_ref()
    }
}

fn read<D: Device>(fs: &mut Fs<D>) -> Result<State, Refusal> {
    let attr = fs.stat(PATH).map_err(|error| match error {
        Error::NotFound => Refusal::GuardMissing,
        other => Refusal::Storage(other),
    })?;
    if attr.kind != absd_fs::Kind::File || attr.size != SECTOR as u64 || attr.readonly {
        return Err(Refusal::GuardCorrupt);
    }
    let handle = fs
        .open(
            PATH,
            OpenFlags {
                read: true,
                ..OpenFlags::default()
            },
        )
        .map_err(Refusal::Storage)?;
    let mut bytes = [0u8; SECTOR];
    let result = fs.read_at(handle, 0, &mut bytes);
    fs.close(handle).map_err(Refusal::Storage)?;
    if result.map_err(Refusal::Storage)? != SECTOR {
        return Err(Refusal::GuardCorrupt);
    }
    State::parse(&bytes).ok_or(Refusal::GuardCorrupt)
}

/// Reads the durable marker without admitting writable entry or mutating it.
pub fn state<D: Device>(fs: &mut Fs<D>) -> Result<State, Refusal> {
    read(fs)
}

/// Read-only assessment shared by served and bounded file-server boots.
/// The resume arm replaces exactly the `(Dirty, Failed | NotReady)`
/// refusal, and only when the slot holds a record that checks against
/// this mount's state; a missing slot or `none` refuses as before, a
/// corrupt slot or a record naming another state refuses by name.
pub fn assess<D: Device>(fs: &mut Fs<D>, resume: Resume) -> Result<Admission, Refusal> {
    let marker = read(fs)?;
    let history = recovery::history(fs)?;
    let previous = history.previous;
    match (marker, previous) {
        (State::Fresh, Previous::None) | (State::Clean, Previous::Ended) => Ok(Admission {
            previous,
            marker,
            local: None,
            image: fs.image_digest(),
            resume: None,
        }),
        (State::Dirty, Previous::Failed | Previous::NotReady | Previous::Ended)
            if resume == Resume::Local =>
        {
            let ledger = history.ledger.ok_or(Refusal::Unfenced(previous))?;
            // An outstanding host act remains its owner's responsibility.
            if resume::read(fs)? != Some(resume::Slot::None) {
                return Err(Refusal::Unfenced(previous));
            }
            Ok(Admission {
                previous,
                marker,
                resume: None,
                image: fs.image_digest(),
                local: Some(resume::State {
                    fs: fs.fs_id(),
                    seq: fs.sequence(),
                    image: fs.image_digest(),
                    ledger_seq: ledger.seq,
                    ledger_boot: ledger.boot,
                    previous,
                }),
            })
        }
        (State::Dirty, Previous::Failed | Previous::NotReady) if resume == Resume::Allowed => {
            let record = match resume::read(fs)? {
                Some(resume::Slot::Record(record)) => record,
                Some(resume::Slot::None) | None => return Err(Refusal::Unfenced(previous)),
            };
            let Some(ledger) = history.ledger else {
                return Err(Refusal::Unfenced(previous));
            };
            let state = resume::State {
                fs: fs.fs_id(),
                seq: fs.sequence(),
                image: fs.image_digest(),
                ledger_seq: ledger.seq,
                ledger_boot: ledger.boot,
                previous,
            };
            if resume::checks(&record, &state) {
                Ok(Admission {
                    previous,
                    marker,
                    local: None,
                    image: state.image,
                    resume: Some(record),
                })
            } else {
                Err(Refusal::ResumeMismatch)
            }
        }
        _ => Err(Refusal::Unfenced(previous)),
    }
}

/// Init's read-only probe. Defer a checking host record to the serving
/// child, which independently rechecks and consumes it via Allowed.
pub fn check_local<D: Device>(fs: &mut Fs<D>) -> Result<Admission, Refusal> {
    match assess(fs, Resume::Local) {
        Err(Refusal::Unfenced(_)) => assess(fs, Resume::Allowed),
        result => result,
    }
}

impl Admission {
    pub fn needs_confirmation(&self) -> bool {
        self.local.is_some()
    }
}

/// First mutation on writable entry. Recheck the read-only assessment and
/// leave the durable dirty marker before any metadata or user-data write.
/// An entry admitted by a resume record leaves the guard alone (it is
/// already dirty) and consumes the record instead: one sector write of
/// `none` at the slot and its flush, the first device write of the boot.
/// Failure of either poisons the mount and nothing else is written; a
/// delayed effect can only write `none`.
pub fn begin<D: Device>(fs: &mut Fs<D>, expected: Admission) -> Result<(), Refusal> {
    let mode = if expected.local.is_some() {
        Resume::Local
    } else if expected.resume.is_some() {
        Resume::Allowed
    } else {
        Resume::Never
    };
    if assess(fs, mode)? != expected {
        return Err(Refusal::GuardCorrupt);
    }
    match expected.resume {
        Some(record) => fs
            .transition_sector_marker(resume::PATH, &resume::encode(&record), &resume::none())
            .map_err(Refusal::Storage),
        None => fs
            .transition_sector_marker(PATH, &expected.marker.bytes(), &State::Dirty.bytes())
            .map_err(Refusal::Storage),
    }
}

/// A bounded offline update (enrollment) changes no recovery facts. The
/// caller owns this writer and has completed all its work successfully.
/// Restore its original admission state only after sync and an unchanged
/// history check; failures retain dirty just as normal service failures do.
/// An entry admitted by a resume record is never a bounded update.
pub fn finish_update<D: Device>(fs: &mut Fs<D>, entry: Admission) -> Result<(), Refusal> {
    if entry.local.is_some()
        || entry.resume.is_some()
        || read(fs)? != State::Dirty
        || recovery::assess(fs)? != entry.previous
    {
        return Err(Refusal::GuardCorrupt);
    }
    fs.sync().map_err(Refusal::Storage)?;
    fs.transition_sector_marker(PATH, &State::Dirty.bytes(), &entry.marker.bytes())
        .map_err(Refusal::Storage)
}

/// Finalization is same-boot continuation under init's retained authority,
/// not recovery of an earlier unclean generation.
pub fn assess_finalization<D: Device>(
    fs: &mut Fs<D>,
    boot: &Boot,
    bounded: bool,
) -> Result<(), Refusal> {
    if read(fs)? != State::Dirty || !recovery::finalization_matches(fs, boot, bounded)? {
        return Err(Refusal::GuardCorrupt);
    }
    Ok(())
}

/// Only init's checked same-boot finalizer calls this after all services
/// and descendants have ended. The clean marker is the last mutation.
pub fn finish<D: Device>(fs: &mut Fs<D>, boot: &Boot, bounded: bool) -> Result<(), Refusal> {
    assess_finalization(fs, boot, bounded)?;
    recovery::completed_as(fs, boot, bounded).map_err(Refusal::Storage)?;
    fs.sync().map_err(Refusal::Storage)?;
    fs.transition_sector_marker(PATH, &State::Dirty.bytes(), &State::Clean.bytes())
        .map_err(Refusal::Storage)?;
    // Durability requires checked data and metadata sync, marker write, then
    // checked FLUSH. Bypass the updated cache for additional verification only.
    fs.set_read_cache(0);
    if read(fs)? != State::Clean {
        return Err(Refusal::GuardCorrupt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{collections::BTreeMap, rc::Rc, vec::Vec};
    use core::cell::RefCell;

    #[derive(Default, Clone)]
    struct Image {
        sectors: BTreeMap<u64, [u8; SECTOR]>,
        writes: usize,
        flushes: usize,
        fail_write: Option<usize>,
        fail_flush: Option<usize>,
        held: Vec<(u64, [u8; SECTOR])>,
        lose_clean_on_flush: bool,
        volatile: Vec<(u64, [u8; SECTOR])>,
    }
    #[derive(Clone, Default)]
    struct Disk(Rc<RefCell<Image>>);
    impl Device for Disk {
        fn sectors(&self) -> u64 {
            2048
        }
        fn read(&mut self, lba: u64, out: &mut [u8; SECTOR]) -> Result<(), Error> {
            *out = self
                .0
                .borrow()
                .sectors
                .get(&lba)
                .copied()
                .unwrap_or([0; SECTOR]);
            Ok(())
        }
        fn write(&mut self, lba: u64, bytes: &[u8; SECTOR]) -> Result<(), Error> {
            let mut disk = self.0.borrow_mut();
            disk.writes += 1;
            if disk.fail_write == Some(disk.writes) {
                disk.fail_write = None;
                disk.held.push((lba, *bytes));
                return Err(Error::Device(-5));
            }
            disk.volatile.push((lba, *bytes));
            disk.sectors.insert(lba, *bytes);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Error> {
            let mut disk = self.0.borrow_mut();
            disk.flushes += 1;
            if disk.fail_flush == Some(disk.flushes) {
                disk.fail_flush = None;
                return Err(Error::Device(-5));
            }
            for (lba, data) in core::mem::take(&mut disk.volatile) {
                if disk.lose_clean_on_flush && data == State::Clean.bytes() {
                    disk.sectors.insert(lba, State::Dirty.bytes());
                }
            }
            Ok(())
        }
    }
    fn put(fs: &mut Fs<Disk>, path: &[u8], bytes: &[u8]) {
        let handle = fs
            .open(
                path,
                OpenFlags {
                    write: true,
                    create: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap();
        assert_eq!(fs.write_at(handle, 0, bytes).unwrap(), bytes.len());
        fs.close(handle).unwrap();
        fs.sync().unwrap();
    }
    fn image(seed: Option<&[u8]>) -> Disk {
        let disk = Disk::default();
        absd_fs::format(&mut disk.clone(), 7).unwrap();
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        fs.mkdir(b"/var").unwrap();
        if let Some(bytes) = seed {
            put(&mut fs, PATH, bytes);
        }
        fs.sync().unwrap();
        disk
    }
    fn boot() -> Boot {
        [b'1'; 32]
    }
    fn counters(disk: &Disk) -> (usize, usize) {
        let d = disk.0.borrow();
        (d.writes, d.flushes)
    }
    fn assessment(disk: &Disk) -> Result<Admission, Refusal> {
        let before = counters(disk);
        let mut fs = Fs::mount(disk.clone(), false).unwrap();
        let result = assess(&mut fs, Resume::Allowed);
        assert_eq!(
            counters(disk),
            before,
            "read-only admission issued write/flush"
        );
        result
    }
    fn release_held(disk: &Disk) {
        let held = core::mem::take(&mut disk.0.borrow_mut().held);
        for (lba, bytes) in held {
            disk.0.borrow_mut().sectors.insert(lba, bytes);
        }
    }
    fn stopped_boot(bounded: bool) -> Disk {
        let disk = image(Some(&State::Fresh.bytes()));
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        let entry = assess(&mut fs, Resume::Never).unwrap();
        begin(&mut fs, entry).unwrap();
        recovery::charge(&mut fs, &boot()).unwrap();
        if !bounded {
            put(
                &mut fs,
                recovery::SERVED_READY,
                &recovery::format_fact(&boot(), None),
            );
            put(
                &mut fs,
                recovery::SERVED_END,
                &recovery::format_fact(&boot(), Some("halt")),
            );
        }
        recovery::stopped(&mut fs, &boot()).unwrap();
        fs.sync().unwrap();
        disk
    }

    #[test]
    fn schema_matches_shared_golden_sectors_and_refuses_partial_seeds() {
        for (state, golden) in [
            (
                State::Fresh,
                include_bytes!("../../fixtures/storage-fence/guard-v1-fresh.bin"),
            ),
            (
                State::Dirty,
                include_bytes!("../../fixtures/storage-fence/guard-v1-dirty.bin"),
            ),
            (
                State::Clean,
                include_bytes!("../../fixtures/storage-fence/guard-v1-clean.bin"),
            ),
        ] {
            assert_eq!(&state.bytes(), golden);
            assert_eq!(State::parse(golden), Some(state));
            assert_eq!(State::parse(&golden[..SECTOR - 1]), None);
            for at in 0..SECTOR {
                let mut changed = *golden;
                changed[at] ^= 1;
                assert_eq!(State::parse(&changed), None);
            }
        }
        assert_eq!(assessment(&image(None)), Err(Refusal::GuardMissing));
        for bytes in [&[0u8; SECTOR][..], &State::Fresh.bytes()[..SECTOR - 1]] {
            assert_eq!(assessment(&image(Some(bytes))), Err(Refusal::GuardCorrupt));
        }
    }

    #[test]
    fn arming_is_one_sector_and_one_flush_without_metadata_changes() {
        let disk = image(Some(&State::Fresh.bytes()));
        let old = disk.0.borrow().sectors.clone();
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        let before = counters(&disk);
        let sequence = fs.sequence();
        let entry = assess(&mut fs, Resume::Never).unwrap();
        begin(&mut fs, entry).unwrap();
        assert_eq!(counters(&disk), (before.0 + 1, before.1 + 1));
        assert_eq!(fs.sequence(), sequence);
        let now = &disk.0.borrow().sectors;
        let changed = now
            .iter()
            .filter(|(lba, bytes)| old.get(lba) != Some(bytes))
            .collect::<Vec<_>>();
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].1, &State::Dirty.bytes());
    }

    #[test]
    fn dirty_guard_refuses_retry_when_failure_precedes_ledger_creation() {
        let disk = image(Some(&State::Fresh.bytes()));
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        let entry = assess(&mut fs, Resume::Never).unwrap();
        begin(&mut fs, entry).unwrap();
        disk.0.borrow_mut().fail_write = Some(counters(&disk).0 + 1);
        assert!(recovery::charge(&mut fs, &boot()).is_err());
        assert_eq!(assessment(&disk), Err(Refusal::Unfenced(Previous::None)));
        release_held(&disk);
        assert_eq!(assessment(&disk), Err(Refusal::Unfenced(Previous::None)));
    }

    #[test]
    fn failed_dirty_write_or_flush_never_permits_another_mutation() {
        for flush in [false, true] {
            let disk = image(Some(&State::Fresh.bytes()));
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Never).unwrap();
            let before = counters(&disk);
            if flush {
                disk.0.borrow_mut().fail_flush = Some(before.1 + 1);
            } else {
                disk.0.borrow_mut().fail_write = Some(before.0 + 1);
            }
            assert!(begin(&mut fs, entry).is_err());
            let stopped = counters(&disk);
            assert!(recovery::charge(&mut fs, &boot()).is_err());
            assert_eq!(counters(&disk), stopped);
            release_held(&disk);
            assert_eq!(assessment(&disk), Err(Refusal::Unfenced(Previous::None)));
        }
    }

    #[test]
    fn only_same_boot_finalization_cleans_served_and_bounded_boots() {
        for bounded in [false, true] {
            let disk = stopped_boot(bounded);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            assert!(assess_finalization(&mut fs, &[b'2'; 32], bounded).is_err());
            finish(&mut fs, &boot(), bounded).unwrap();
            assert_eq!(assessment(&disk).unwrap().previous, Previous::Ended);
            assert!(
                finish(&mut fs, &boot(), bounded).is_err(),
                "duplicate finalizer admitted"
            );
        }
    }

    #[test]
    fn repair_rechecks_enrollment_identity_and_fence_at_publication() {
        use crate::repair::{self, PROFILE, SAVED};
        let disk = stopped_boot(false);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        finish(&mut fs, &boot(), false).unwrap();
        fs.mkdir(b"/home").unwrap();
        fs.mkdir(b"/home/operator").unwrap();
        fs.mkdir(LOCAL_PATH.rsplitn(2,|b|*b==b'/').nth(1).unwrap()).unwrap();
        let local=local_record(&[3;48]);
        let secondary=local_record(&[4;48]);
        put(&mut fs,LOCAL_PATH,&local);
        put(&mut fs,PROFILE,b"shutdown");
        put(&mut fs,resume::PATH,&resume::none());
        let before=counters(&disk);
        assert!(repair::inspect(&mut fs).is_err());
        assert!(repair::enroll(&mut fs,&[secondary,local].concat()).is_err());
        assert_eq!(before,counters(&disk));
        repair::enroll(&mut fs,&[local,secondary].concat()).unwrap();
        let old=repair::inspect(&mut fs).unwrap();
        repair::enroll(&mut fs,&local).unwrap();
        let before=counters(&disk);
        assert!(repair::set_aside(&mut fs,old).is_err());
        assert_eq!(before,counters(&disk));
        repair::enroll(&mut fs,&[local,secondary].concat()).unwrap();
        let old=repair::inspect(&mut fs).unwrap();
        put(&mut fs,resume::PATH,&[5;SECTOR]);
        let before=counters(&disk);
        assert!(repair::set_aside(&mut fs,old).is_err());
        assert_eq!(before,counters(&disk));
        put(&mut fs,resume::PATH,&resume::none());
        let old=repair::inspect(&mut fs).unwrap();
        let attr=fs.stat(PROFILE).unwrap();
        repair::set_aside(&mut fs,old).unwrap();
        let fs=Fs::mount(disk.clone(),false).unwrap();
        assert_eq!(fs.stat(SAVED),Ok(attr));
        assert_eq!(fs.stat(PROFILE),Err(Error::NotFound));
        assert_eq!(assessment(&disk).unwrap().previous,Previous::Ended);
    }

    #[test]
    fn bounded_update_restores_only_unchanged_history_after_success() {
        let disk = image(Some(&State::Fresh.bytes()));
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        let entry = assess(&mut fs, Resume::Never).unwrap();
        begin(&mut fs, entry).unwrap();
        put(&mut fs, b"/var/updated", b"verified update");
        assert_eq!(assessment(&disk), Err(Refusal::Unfenced(Previous::None)));
        finish_update(&mut fs, entry).unwrap();
        let before = counters(&disk);
        assert_eq!(begin(&mut fs, entry), Err(Refusal::GuardCorrupt));
        assert_eq!(counters(&disk), before);
        let renewed = assessment(&disk).unwrap();
        begin(&mut fs, renewed).unwrap();
        recovery::charge(&mut fs, &boot()).unwrap();
        assert!(finish_update(&mut fs, entry).is_err());
        assert!(assess(&mut fs, Resume::Never).is_err());
    }

    #[test]
    fn clean_restart_requires_the_assessed_commit_and_accepts_a_new_assessment() {
        let make_clean = |path: &[u8]| {
            let disk = stopped_boot(false);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            put(&mut fs, path, b"saved");
            finish(&mut fs, &boot(), false).unwrap();
            disk
        };
        let first = make_clean(b"/var/one");
        let replacement = make_clean(b"/var/two");
        let stale = assessment(&first).unwrap();
        let reader = Fs::mount(first, false).unwrap();
        let mut writer = Fs::mount(replacement.clone(), true).unwrap();
        assert_eq!(reader.fs_id(), writer.fs_id());
        assert_eq!(reader.sequence(), writer.sequence());
        assert_ne!(reader.image_digest(), writer.image_digest());
        let before = counters(&replacement);
        assert_eq!(begin(&mut writer, stale), Err(Refusal::GuardCorrupt));
        assert_eq!(counters(&replacement), before);
        let current = assessment(&replacement).unwrap();
        begin(&mut writer, current).unwrap();
        assert_eq!(
            recovery::charge(&mut writer, &recovered()).unwrap().1,
            Previous::Ended
        );
        put(&mut writer, b"/var/new", b"after restart");
        drop(writer);
        let reader = Fs::mount(replacement, false).unwrap();
        assert_eq!(reader.stat(b"/var/new").unwrap().size, 13);
    }

    #[test]
    fn every_finalizer_write_and_flush_interruption_is_conservative() {
        let original = stopped_boot(false);
        let before = counters(&original);
        finish(
            &mut Fs::mount(original.clone(), true).unwrap(),
            &boot(),
            false,
        )
        .unwrap();
        let after = counters(&original);
        for flush in [false, true] {
            let count = if flush {
                after.1 - before.1
            } else {
                after.0 - before.0
            };
            assert!(count > 0);
            for offset in 1..=count {
                let disk = stopped_boot(false);
                let before = counters(&disk);
                if flush {
                    disk.0.borrow_mut().fail_flush = Some(before.1 + offset);
                } else {
                    disk.0.borrow_mut().fail_write = Some(before.0 + offset);
                }
                match Fs::mount(disk.clone(), true) {
                    Ok(mut fs) => assert!(finish(&mut fs, &boot(), false).is_err()),
                    Err(Error::Device(-5)) if flush => {}
                    other => panic!("unexpected mount outcome: {}", other.is_ok()),
                }
                // Clean is possible only after all ordinary filesystem
                // writes and their successful flush preceded its command.
                for delayed in [false, true] {
                    if delayed {
                        release_held(&disk);
                    }
                    match assessment(&disk) {
                        Ok(entry) => assert_eq!(
                            (entry.marker, entry.previous),
                            (State::Clean, Previous::Ended)
                        ),
                        Err(Refusal::Unfenced(_)) => {}
                        other => panic!("unexpected recovery after interruption: {other:?}"),
                    }
                }
            }
        }
    }

    #[test]
    fn host_record_falls_through_without_a_local_prompt_or_write() {
        for p in [Previous::Failed, Previous::NotReady] {
            let (disk, record) = authorized(p);
            let before = counters(&disk);
            let mut ro = Fs::mount(disk.clone(), false).unwrap();
            let entry = check_local(&mut ro).unwrap();
            assert_eq!(entry.resumed(), Some(&record));
            assert!(!entry.needs_confirmation());
            assert_eq!(before, counters(&disk));
            drop(ro);
            let mut fs = Fs::mount(disk, true).unwrap();
            let serving = assess(&mut fs, Resume::Allowed).unwrap();
            assert_eq!(entry, serving);
            begin(&mut fs, serving).unwrap();
            assert_eq!(resume::read(&mut fs).unwrap(), Some(resume::Slot::None));
            assert!(check_local(&mut fs).unwrap().needs_confirmation());
        }
    }

    #[test]
    fn every_enrollment_cut_keeps_a_local_path_back() {
        let disk = image(Some(&State::Fresh.bytes()));
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        assert!(!enrollment_pending(&mut fs));
        #[cfg(feature = "no-ssh")]
        fs.mkdir(crate::accounts::DIR).unwrap();
        #[cfg(not(feature = "no-ssh"))]
        fs.mkdir(b"/ssh").unwrap();
        put(&mut fs, LOCAL_PATH, LOCAL_PENDING);
        assert!(enrollment_pending(&mut fs));
        let mut sector = [0; SECTOR];
        sector[..87].copy_from_slice(LOCAL_PENDING);
        let lba = slot_sector(&disk, &sector);
        let before = counters(&disk);
        let data = core::array::from_fn(|i| i as u8);
        let saved = local_record(&data);
        put(&mut fs, LOCAL_PATH, &saved);
        // Verify the production in-place filesystem write fits one sector.
        assert_eq!(counters(&disk), (before.0 + 1, before.1 + 1));
        let actual = slot_bytes(&disk, lba);
        assert_eq!(&actual[..87], &saved);
        assert!(!enrollment_pending(&mut fs));
        drop(fs);
        for cut in 0..=SECTOR {
            let mut torn = sector;
            torn[..cut].copy_from_slice(&actual[..cut]);
            disk.0.borrow_mut().sectors.insert(lba, torn);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            if torn[..87] == saved {
                assert_eq!(saved_local(&torn[..87]), Some(&data));
                assert!(!enrollment_pending(&mut fs));
            } else {
                assert!(enrollment_pending(&mut fs), "cut {cut}");
                put(&mut fs, LOCAL_PATH, &local_record(&[99; 48]));
                assert!(!enrollment_pending(&mut fs));
            }
        }
        let other = local_record(&[77; 48]);
        for cut in 0..=87 {
            let mut mix = saved;
            mix[..cut].copy_from_slice(&other[..cut]);
            assert_eq!(retry_local(&mix), mix != saved && mix != other);
        }
        let mut legacy = *LOCAL_PENDING;
        legacy[13..21].copy_from_slice(b"operator");
        assert!(!retry_local(&legacy));
        assert!(!retry_local(&[0; 87]));
    }

    #[test]
    fn clean_cannot_land_before_the_completed_fact() {
        for bounded in [false, true] {
            let disk = stopped_boot(bounded);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let mut durable = disk.0.borrow().clone();
            assert!(durable.volatile.is_empty());
            disk.0.borrow_mut().fail_flush = Some(durable.flushes + 1);
            assert_eq!(
                finish(&mut fs, &boot(), bounded),
                Err(Refusal::Storage(Error::Device(-5)))
            );
            // Cut at the first finalizer flush. Lose the completion write
            // but let any submitted Clean reach media ahead of it.
            let pending = core::mem::take(&mut disk.0.borrow_mut().volatile);
            assert!(!pending.is_empty());
            for (lba, bytes) in pending {
                if bytes == State::Clean.bytes() {
                    durable.sectors.insert(lba, bytes);
                }
            }
            let mut reboot = Fs::mount(Disk(Rc::new(RefCell::new(durable))), false).unwrap();
            assert_ne!(recovery::assess(&mut reboot).unwrap(), Previous::Ended);
            assert_eq!(state(&mut reboot), Ok(State::Dirty));
        }
    }

    #[test]
    fn clean_must_be_read_from_media_after_flush() {
        let disk = stopped_boot(false);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        fs.set_read_cache(8);
        disk.0.borrow_mut().lose_clean_on_flush = true;
        assert_eq!(finish(&mut fs, &boot(), false), Err(Refusal::GuardCorrupt));
    }

    #[test]
    fn clean_readback_bypasses_a_cached_guard_block() {
        let disk = stopped_boot(false);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        fs.set_read_cache(8);
        // A sector read alone never fills the block cache. Seed a full
        // block in the fixture, then restore the fixed guard size.
        let mut block = [0; absd_fs::BLOCK];
        block[..SECTOR].copy_from_slice(&State::Dirty.bytes());
        put(&mut fs, PATH, &block);
        let handle = fs
            .open(
                PATH,
                OpenFlags {
                    write: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap();
        fs.set_len(handle, SECTOR as u64).unwrap();
        fs.close(handle).unwrap();
        fs.sync().unwrap();
        let hits = fs.read_cache_stats().hits;
        assert_eq!(state(&mut fs), Ok(State::Dirty));
        assert_eq!(fs.read_cache_stats().hits, hits + 1);
        // The marker write patches the cached copy to Clean even when
        // the device returns Dirty after its reported flush.
        disk.0.borrow_mut().lose_clean_on_flush = true;
        assert_eq!(finish(&mut fs, &boot(), false), Err(Refusal::GuardCorrupt));
    }

    #[test]
    fn completed_but_still_dirty_restarts_only_with_local_retirement() {
        let disk = stopped_boot(false);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        put(&mut fs, resume::PATH, &resume::none());
        recovery::completed_as(&mut fs, &boot(), false).unwrap();
        fs.sync().unwrap();
        drop(fs); // power lost before writing Clean
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        for mode in [Resume::Never, Resume::Allowed] {
            assert_eq!(
                assess(&mut fs, mode),
                Err(Refusal::Unfenced(Previous::Ended))
            );
        }
        let entry = assess(&mut fs, Resume::Local).unwrap();
        begin(&mut fs, entry).unwrap();
        let (ledger, previous) = recovery::charge(&mut fs, &recovered()).unwrap();
        assert_eq!(
            (previous, ledger.streak, ledger.seq),
            (Previous::Ended, 0, 2)
        );
        for path in [
            recovery::SERVED_READY,
            recovery::SERVED_END,
            recovery::SERVED_STOPPED,
        ] {
            put(&mut fs, path, &recovery::format_fact(&recovered(), None));
        }
        finish(&mut fs, &recovered(), false).unwrap();
        // Generic publication after a lost fence remains usable on clean history.
        assert_eq!(assessment(&disk).unwrap().previous, Previous::Ended);
    }

    #[test]
    fn volatile_charge_subsets_can_land_in_reverse_before_retry() {
        for p in [Previous::Failed, Previous::NotReady] {
            let (disk, record) = authorized(p);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            fs.transition_sector_marker(resume::PATH, &resume::encode(&record), &resume::none())
                .unwrap();
            let entry = assess(&mut fs, Resume::Local).unwrap();
            begin(&mut fs, entry).unwrap();
            let durable = disk.0.borrow().clone();
            assert!(durable.volatile.is_empty());
            disk.0.borrow_mut().fail_flush = Some(durable.flushes + 1);
            assert!(recovery::charge(&mut fs, &recovered()).is_err());
            let pending = core::mem::take(&mut disk.0.borrow_mut().volatile);
            assert_eq!(pending.len(), 5, "ledger and four separate facts");
            // Every prefix cut is included by dropping the suffix. Rebuild
            // from the last flush, never the read-visible working copy.
            for mask in 0..1usize << pending.len() {
                let retry = Disk(Rc::new(RefCell::new(durable.clone())));
                for (i, (lba, data)) in pending.iter().enumerate().rev() {
                    if mask & (1 << i) != 0 {
                        retry.0.borrow_mut().sectors.insert(*lba, *data);
                    }
                }
                let mut fs = Fs::mount(retry, true).unwrap();
                assert_eq!(state(&mut fs), Ok(State::Dirty));
                assert!(assess(&mut fs, Resume::Allowed).is_err());
                let next = assess(&mut fs, Resume::Local).unwrap();
                assert!(matches!(
                    next.previous,
                    Previous::Failed | Previous::NotReady
                ));
                begin(&mut fs, next).unwrap();
                let (ledger, _) = recovery::charge(&mut fs, &[b'3'; 32]).unwrap();
                assert_eq!(ledger.seq, if mask & 1 == 0 { 2 } else { 3 });
            }
        }
    }

    // -- operator-authorized resume (absd-coord #63, ACCEPTANCE-v5 B1, R4e) --

    #[test]
    fn every_local_recovery_io_boundary_can_restart_after_retirement() {
        // Atomic sectors. Either outcome of the interrupted command must
        // precede the new mount. Never inject a ghost after retirement.
        for fail_flush in [false, true] {
            for landed in [false, true] {
                let mut step = 0;
                loop {
                    step += 1;
                    let (disk, record) = authorized(Previous::Failed);
                    let mut fs = Fs::mount(disk.clone(), true).unwrap();
                    fs.transition_sector_marker(
                        resume::PATH,
                        &resume::encode(&record),
                        &resume::none(),
                    )
                    .unwrap();
                    put(&mut fs, b"/var/proof", b"saved");
                    let entry = assess(&mut fs, Resume::Local).unwrap();
                    {
                        let mut d = disk.0.borrow_mut();
                        if fail_flush {
                            d.fail_flush = Some(d.flushes + step);
                        } else {
                            d.fail_write = Some(d.writes + step);
                        }
                    }
                    let result =
                        begin(&mut fs, entry).and_then(|_| recovery::charge(&mut fs, &recovered()));
                    drop(fs);
                    if result.is_ok() {
                        assert!(step > 1);
                        break;
                    }
                    {
                        let d = disk.0.borrow();
                        assert!(
                            d.fail_flush.is_none() && d.fail_write.is_none(),
                            "unexpected failure at {step}"
                        );
                    }
                    if landed {
                        release_held(&disk);
                    } else {
                        disk.0.borrow_mut().held.clear();
                    }
                    let mut retry = Fs::mount(disk.clone(), true).unwrap();
                    assert_eq!(state(&mut retry), Ok(State::Dirty));
                    assert!(assess(&mut retry, Resume::Never).is_err());
                    let next = assess(&mut retry, Resume::Local).unwrap();
                    assert!(matches!(
                        next.previous,
                        Previous::Failed | Previous::NotReady
                    ));
                    begin(&mut retry, next).unwrap();
                    let (ledger, _) = recovery::charge(&mut retry, &[b'3'; 32]).unwrap();
                    assert!((2..=3).contains(&ledger.seq));
                    let proof = retry
                        .open(
                            b"/var/proof",
                            OpenFlags {
                                read: true,
                                ..OpenFlags::default()
                            },
                        )
                        .unwrap();
                    let mut bytes = [0; 5];
                    assert_eq!(retry.read_at(proof, 0, &mut bytes), Ok(5));
                    assert_eq!(&bytes, b"saved");
                    retry.close(proof).unwrap();
                }
            }
        }
    }

    #[test]
    fn local_repair_preserves_dirty_until_a_real_shutdown() {
        for p in [Previous::Failed, Previous::NotReady] {
            let (disk, record) = authorized(p);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            assert!(assess(&mut fs, Resume::Local).is_err());
            fs.transition_sector_marker(resume::PATH, &resume::encode(&record), &resume::none())
                .unwrap();
            drop(fs);
            let before = counters(&disk);
            let mut ro = Fs::mount(disk.clone(), false).unwrap();
            assert_eq!(assess(&mut ro, Resume::Allowed), Err(Refusal::Unfenced(p)));
            let entry = assess(&mut ro, Resume::Local).unwrap();
            assert_eq!(before, counters(&disk));
            drop(ro);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            begin(&mut fs, entry).unwrap();
            assert_eq!(read(&mut fs), Ok(State::Dirty));
            let (new, how) = recovery::charge(&mut fs, &recovered()).unwrap();
            assert_eq!((new.seq, how), (2, p));
            assert!(finish(&mut fs, &recovered(), false).is_err());
            assert_eq!(read(&mut fs), Ok(State::Dirty));
            for path in [
                recovery::SERVED_READY,
                recovery::SERVED_END,
                recovery::SERVED_STOPPED,
            ] {
                put(&mut fs, path, &recovery::format_fact(&recovered(), None));
            }
            fs.sync().unwrap();
            finish(&mut fs, &recovered(), false).unwrap();
            assert_eq!(read(&mut fs), Ok(State::Clean));
            assert_eq!(assessment(&disk).unwrap().previous, Previous::Ended);
        }
    }

    /// The recovered boot's identity; `boot()` is the original history's.
    fn recovered() -> Boot {
        [b'2'; 32]
    }

    /// A served image after an unclean stop with history `p`: guard
    /// `dirty`, the slot `none`, the old boot's ledger, and (for `Failed`)
    /// its `served-ready` fact; for `NotReady` the old ledger with no
    /// matching fact. Then the host's act: the record for exactly this
    /// committed state written at the slot.
    fn authorized(p: Previous) -> (Disk, resume::Record) {
        let disk = image(Some(&State::Fresh.bytes()));
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        put(&mut fs, resume::PATH, &resume::none());
        let entry = assess(&mut fs, Resume::Never).unwrap();
        begin(&mut fs, entry).unwrap();
        recovery::charge(&mut fs, &boot()).unwrap();
        if p == Previous::Failed {
            put(
                &mut fs,
                recovery::SERVED_READY,
                &recovery::format_fact(&boot(), None),
            );
        }
        fs.sync().unwrap();
        drop(fs);
        assert_eq!(assessment(&disk), Err(Refusal::Unfenced(p)));
        let mut read_only = Fs::mount(disk.clone(), false).unwrap();
        let ledger = recovery::history(&mut read_only).unwrap().ledger.unwrap();
        let record = resume::Record {
            id: [b'a'; 32],
            fs: read_only.fs_id(),
            seq: read_only.sequence(),
            image: read_only.image_digest(),
            ledger_seq: ledger.seq,
            ledger_boot: ledger.boot,
            previous: p,
            time: 1,
        };
        drop(read_only);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        fs.transition_sector_marker(resume::PATH, &resume::none(), &resume::encode(&record))
            .unwrap();
        drop(fs);
        (disk, record)
    }

    fn slot_sector(disk: &Disk, bytes: &[u8; SECTOR]) -> u64 {
        *disk
            .0
            .borrow()
            .sectors
            .iter()
            .find(|(_, held)| *held == bytes)
            .map(|(lba, _)| lba)
            .expect("slot sector")
    }

    fn slot_bytes(disk: &Disk, lba: u64) -> [u8; SECTOR] {
        disk.0
            .borrow()
            .sectors
            .get(&lba)
            .copied()
            .unwrap_or([0; SECTOR])
    }

    fn admitted_by(disk: &Disk, record: &resume::Record) {
        let entry = assessment(disk).expect("re-admission");
        assert_eq!(
            (entry.previous, entry.marker, entry.resumed()),
            (record.previous, State::Dirty, Some(record))
        );
    }

    #[test]
    fn a_checking_record_admits_only_the_serving_entry_and_only_the_exact_state() {
        for p in [Previous::Failed, Previous::NotReady] {
            let (disk, record) = authorized(p);
            admitted_by(&disk, &record);
            // R4f: the finalizer, enrollment and bounded updates never resume.
            let mut fs = Fs::mount(disk.clone(), false).unwrap();
            assert_eq!(assess(&mut fs, Resume::Never), Err(Refusal::Unfenced(p)));
            assert!(assess_finalization(&mut fs, &boot(), false).is_err());
            drop(fs);
            // Transplanted or forged records: refused by name, before any write.
            let lba = slot_sector(&disk, &resume::encode(&record));
            for (name, bytes) in [
                (
                    "seq",
                    resume::encode(&resume::Record {
                        seq: record.seq + 1,
                        ..record
                    }),
                ),
                (
                    "fs",
                    resume::encode(&resume::Record {
                        fs: record.fs + 1,
                        ..record
                    }),
                ),
                (
                    "image",
                    resume::encode(&resume::Record {
                        image: [0xab; 32],
                        ..record
                    }),
                ),
                (
                    "ledger_seq",
                    resume::encode(&resume::Record {
                        ledger_seq: record.ledger_seq + 1,
                        ..record
                    }),
                ),
                (
                    "ledger_boot",
                    resume::encode(&resume::Record {
                        ledger_boot: [b'9'; 32],
                        ..record
                    }),
                ),
                (
                    "previous",
                    resume::encode(&resume::Record {
                        previous: if p == Previous::Failed {
                            Previous::NotReady
                        } else {
                            Previous::Failed
                        },
                        ..record
                    }),
                ),
            ] {
                disk.0.borrow_mut().sectors.insert(lba, bytes);
                assert_eq!(assessment(&disk), Err(Refusal::ResumeMismatch), "{name}");
            }
            for bytes in [
                *include_bytes!("../../fixtures/storage-fence/resume-v1-torn-40.bin"),
                *include_bytes!("../../fixtures/storage-fence/resume-v1-torn-200.bin"),
                [0u8; SECTOR],
            ] {
                disk.0.borrow_mut().sectors.insert(lba, bytes);
                assert_eq!(assessment(&disk), Err(Refusal::ResumeCorrupt));
            }
            disk.0.borrow_mut().sectors.insert(lba, resume::none());
            assert_eq!(assessment(&disk), Err(Refusal::Unfenced(p)));
            disk.0
                .borrow_mut()
                .sectors
                .insert(lba, resume::encode(&record));
            admitted_by(&disk, &record);
        }
    }

    #[test]
    fn consumption_is_one_slot_write_and_one_flush_that_leaves_the_guard_dirty() {
        for p in [Previous::Failed, Previous::NotReady] {
            let (disk, record) = authorized(p);
            let old = disk.0.borrow().sectors.clone();
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let before = counters(&disk);
            let sequence = fs.sequence();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            begin(&mut fs, entry).unwrap();
            assert_eq!(counters(&disk), (before.0 + 1, before.1 + 1));
            assert_eq!(fs.sequence(), sequence);
            let now = &disk.0.borrow().sectors;
            let changed = now
                .iter()
                .filter(|(lba, bytes)| old.get(lba) != Some(bytes))
                .collect::<Vec<_>>();
            assert_eq!(changed.len(), 1);
            assert_eq!(changed[0].1, &resume::none());
            assert!(old.values().any(|bytes| bytes == &State::Dirty.bytes()));
            assert!(now.values().any(|bytes| bytes == &State::Dirty.bytes()));
            // An entry admitted by a record is never a bounded update.
            assert!(finish_update(&mut fs, entry).is_err());
            drop(fs);
            // Consumed: the slot is none, the guard dirty, the history unchanged.
            assert_eq!(assessment(&disk), Err(Refusal::Unfenced(p)));
            let _ = record;
        }
    }

    /// ACCEPTANCE-v5 B1 (a)-(h), DESIGN-v5 2.6 boundary table, for both
    /// histories `p`: what the next read-only assessment says after an
    /// interruption at each consumption and charge write or flush.
    #[test]
    fn consumption_and_charge_boundaries_hold_for_both_histories() {
        for p in [Previous::Failed, Previous::NotReady] {
            // (a) the consumption write fails and has not landed: R valid, p, re-admitted.
            // (b) the held write lands after the next assessment: none, p, refused.
            let (disk, record) = authorized(p);
            let lba = slot_sector(&disk, &resume::encode(&record));
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            let before = counters(&disk);
            disk.0.borrow_mut().fail_write = Some(before.0 + 1);
            assert!(begin(&mut fs, entry).is_err());
            assert!(fs.poisoned());
            assert!(recovery::charge(&mut fs, &recovered()).is_err());
            assert_eq!(
                counters(&disk).0,
                before.0 + 1,
                "(a) nothing else was written"
            );
            drop(fs);
            assert_eq!(slot_bytes(&disk, lba), resume::encode(&record));
            admitted_by(&disk, &record);
            release_held(&disk);
            assert_eq!(slot_bytes(&disk, lba), resume::none());
            assert_eq!(assessment(&disk), Err(Refusal::Unfenced(p)), "(b)");

            // (c) the consumption flush fails: the write landed, the mount is
            // poisoned, nothing else is written; none, p, refused.
            let (disk, record) = authorized(p);
            let lba = slot_sector(&disk, &resume::encode(&record));
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            let before = counters(&disk);
            disk.0.borrow_mut().fail_flush = Some(before.1 + 1);
            assert!(begin(&mut fs, entry).is_err());
            assert!(fs.poisoned());
            assert!(recovery::charge(&mut fs, &recovered()).is_err());
            assert_eq!(
                counters(&disk).0,
                before.0 + 1,
                "(c) nothing else was written"
            );
            drop(fs);
            assert_eq!(slot_bytes(&disk, lba), resume::none());
            assert_eq!(assessment(&disk), Err(Refusal::Unfenced(p)), "(c)");

            // (d) charge's ledger write fails before landing: none, p, refused;
            // once it lands late: not_ready.
            let (disk, record) = authorized(p);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            begin(&mut fs, entry).unwrap();
            disk.0.borrow_mut().fail_write = Some(counters(&disk).0 + 1);
            assert!(recovery::charge(&mut fs, &recovered()).is_err());
            drop(fs);
            assert_eq!(assessment(&disk), Err(Refusal::Unfenced(p)), "(d)");
            release_held(&disk);
            assert_eq!(
                assessment(&disk),
                Err(Refusal::Unfenced(Previous::NotReady)),
                "(d) landed late"
            );
            let _ = record;

            // (e) the ledger landed, the first fact write fails: not_ready for both p.
            let (disk, _) = authorized(p);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            begin(&mut fs, entry).unwrap();
            disk.0.borrow_mut().fail_write = Some(counters(&disk).0 + 2);
            assert!(recovery::charge(&mut fs, &recovered()).is_err());
            drop(fs);
            assert_eq!(
                assessment(&disk),
                Err(Refusal::Unfenced(Previous::NotReady)),
                "(e)"
            );
            release_held(&disk);
            assert_eq!(
                assessment(&disk),
                Err(Refusal::Unfenced(Previous::NotReady)),
                "(e) landed late"
            );

            // (f) every fact landed, charge's sync fails: not_ready.
            let (disk, _) = authorized(p);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            begin(&mut fs, entry).unwrap();
            disk.0.borrow_mut().fail_flush = Some(counters(&disk).1 + 1);
            assert!(recovery::charge(&mut fs, &recovered()).is_err());
            assert!(fs.poisoned());
            drop(fs);
            assert_eq!(
                assessment(&disk),
                Err(Refusal::Unfenced(Previous::NotReady)),
                "(f)"
            );

            // (g) success, then an orderly end: clean+ended, admitted by the unchanged arm.
            let (disk, _) = authorized(p);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            begin(&mut fs, entry).unwrap();
            let (ledger, how) = recovery::charge(&mut fs, &recovered()).unwrap();
            assert_eq!((ledger.boot, how), (recovered(), p));
            put(
                &mut fs,
                recovery::SERVED_READY,
                &recovery::format_fact(&recovered(), None),
            );
            put(
                &mut fs,
                recovery::SERVED_END,
                &recovery::format_fact(&recovered(), Some("halt")),
            );
            recovery::stopped(&mut fs, &recovered()).unwrap();
            fs.sync().unwrap();
            finish(&mut fs, &recovered(), false).unwrap();
            drop(fs);
            let entry = assessment(&disk).unwrap();
            assert_eq!(
                (entry.marker, entry.previous, entry.resumed()),
                (State::Clean, Previous::Ended, None),
                "(g)"
            );

            // (h) success, then an abrupt end: charge alone establishes
            // not_ready; the recovered boot's own ready fact makes it failed.
            let (disk, _) = authorized(p);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            begin(&mut fs, entry).unwrap();
            recovery::charge(&mut fs, &recovered()).unwrap();
            drop(fs);
            assert_eq!(
                assessment(&disk),
                Err(Refusal::Unfenced(Previous::NotReady)),
                "(h) charged only"
            );
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            put(
                &mut fs,
                recovery::SERVED_READY,
                &recovery::format_fact(&recovered(), None),
            );
            drop(fs);
            assert_eq!(
                assessment(&disk),
                Err(Refusal::Unfenced(Previous::Failed)),
                "(h) ready then gone"
            );
        }
    }

    /// Every write and flush offset of consumption plus charge, both
    /// histories, with and without the failed effect landing late: the
    /// next assessment is the original history's re-admission with R
    /// still on the disk, or a refusal of `p` or `not_ready`; never an
    /// admission of a changed state.
    #[test]
    fn every_consumption_and_charge_interruption_is_conservative() {
        for p in [Previous::Failed, Previous::NotReady] {
            let (original, record) = authorized(p);
            let before = counters(&original);
            let mut fs = Fs::mount(original.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            begin(&mut fs, entry).unwrap();
            recovery::charge(&mut fs, &recovered()).unwrap();
            drop(fs);
            let after = counters(&original);
            for flush in [false, true] {
                let count = if flush {
                    after.1 - before.1
                } else {
                    after.0 - before.0
                };
                assert!(count >= 2);
                for offset in 1..=count {
                    let (disk, record) = authorized(p);
                    let lba = slot_sector(&disk, &resume::encode(&record));
                    let before = counters(&disk);
                    if flush {
                        disk.0.borrow_mut().fail_flush = Some(before.1 + offset);
                    } else {
                        disk.0.borrow_mut().fail_write = Some(before.0 + offset);
                    }
                    match Fs::mount(disk.clone(), true) {
                        Ok(mut fs) => {
                            let outcome = assess(&mut fs, Resume::Allowed)
                                .and_then(|entry| begin(&mut fs, entry))
                                .and_then(|()| recovery::charge(&mut fs, &recovered()).map(|_| ()));
                            assert!(outcome.is_err(), "p={p:?} flush={flush} offset={offset}");
                        }
                        Err(Error::Device(-5)) if flush => {}
                        other => panic!("unexpected mount outcome: {}", other.is_ok()),
                    }
                    for delayed in [false, true] {
                        if delayed {
                            release_held(&disk);
                        }
                        match assessment(&disk) {
                            Ok(entry) => {
                                assert_eq!(
                                    entry.resumed(),
                                    Some(&record),
                                    "p={p:?} flush={flush} offset={offset}"
                                );
                                assert_eq!(slot_bytes(&disk, lba), resume::encode(&record));
                            }
                            Err(Refusal::Unfenced(how)) => assert!(
                                how == p || how == Previous::NotReady,
                                "p={p:?} flush={flush} offset={offset} delayed={delayed}: {how:?}"
                            ),
                            other => panic!("unexpected assessment after interruption: {other:?}"),
                        }
                    }
                }
            }
            let _ = record;
        }
    }

    /// ACCEPTANCE-v5 R4e, the disclosed pre-charge replay limit: after
    /// consumption and before charge's first in-place write the five
    /// fields are unchanged, so a raw restore of the saved slot sector
    /// re-admits the identical state. Raw writes are outside every tool.
    #[test]
    fn replay_before_charge_readmits_the_identical_state_and_after_charge_mismatches() {
        for p in [Previous::Failed, Previous::NotReady] {
            let (disk, record) = authorized(p);
            let lba = slot_sector(&disk, &resume::encode(&record));
            let saved = slot_bytes(&disk, lba);
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            begin(&mut fs, entry).unwrap();
            disk.0.borrow_mut().fail_write = Some(counters(&disk).0 + 1);
            assert!(recovery::charge(&mut fs, &recovered()).is_err());
            drop(fs);
            assert_eq!(assessment(&disk), Err(Refusal::Unfenced(p)));
            disk.0.borrow_mut().sectors.insert(lba, saved);
            admitted_by(&disk, &record);
            // R4d: once the ledger moved, the same sector no longer names the state.
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            let entry = assess(&mut fs, Resume::Allowed).unwrap();
            begin(&mut fs, entry).unwrap();
            recovery::charge(&mut fs, &recovered()).unwrap();
            drop(fs);
            disk.0.borrow_mut().sectors.insert(lba, saved);
            assert_eq!(assessment(&disk), Err(Refusal::ResumeMismatch));
        }
    }
}
