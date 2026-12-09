//! Host tests of the memory-object tables against the real frame allocator
//! over an owned arena (frames are written at their own addresses). Page
//! tables are not involved here; examples/memory_object_vm.rs covers them.
extern crate std;
use super::*;
use crate::memory::FrameState;
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::boxed::Box;
use std::vec::Vec;

pub(crate) struct Arena {
    ptr: *mut u8,
    layout: Layout,
}

impl Arena {
    pub(crate) fn new(pages: usize) -> (Self, Box<FrameAllocator>) {
        let layout =
            Layout::from_size_align(pages * PAGE_SIZE as usize, PAGE_SIZE as usize).unwrap();
        let ptr = unsafe { alloc_zeroed(layout) };
        assert!(!ptr.is_null());
        let start = ptr as u64;
        let mut frames = Box::new(FrameAllocator::with_base(start));
        frames.add_usable(start, start + layout.size() as u64);
        (Self { ptr, layout }, frames)
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr, self.layout) }
    }
}

const fn party(pid: u64) -> Identity {
    Identity {
        pid,
        incarnation: pid + 100,
    }
}

fn objects() -> Box<MemoryObjects> {
    Box::new(MemoryObjects::new())
}

/// A stand-in for the handle tables: the ids each process holds.
#[derive(Default)]
struct Holders3 {
    held: Vec<(u64, MemoryId)>,
}

impl Holders3 {
    fn count(&self, index: usize) -> u32 {
        self.held
            .iter()
            .filter(|(_, id)| id.index() == index)
            .count() as u32
    }
    fn drop_all(&mut self, objects: &mut MemoryObjects, frames: &mut FrameAllocator, pid: u64) {
        while let Some(at) = self.held.iter().position(|(p, _)| *p == pid) {
            let (_, id) = self.held.swap_remove(at);
            unsafe { objects.release_handle(frames, id) };
        }
    }
}

fn audit(objects: &MemoryObjects, frames: &FrameAllocator, holders: &Holders3) {
    unsafe { objects.audit(frames, |index| holders.count(index)) }.unwrap();
}

fn exit(
    objects: &mut MemoryObjects,
    frames: &mut FrameAllocator,
    holders: &mut Holders3,
    pid: u64,
) {
    unsafe { objects.process_exit(frames, party(pid), |_| {}, |_| {}) };
    holders.drop_all(objects, frames, pid);
    assert_eq!(objects.records_of(party(pid)), 0);
    assert_eq!(objects.next_in_custody_of(party(pid)), None);
    assert_eq!(
        frames.check_reclaimed(pid as u32),
        0,
        "pid {pid} still charged"
    );
}

#[test]
fn create_charges_the_creator_once_and_the_last_handle_frees_everything() {
    let (_arena, mut frames) = Arena::new(1100);
    let mut objects = objects();
    let free = frames.free_frames();
    for bad in [0, MEM_OBJECT_MAX_PAGES + 1, u64::MAX] {
        assert_eq!(
            unsafe { objects.create(&mut frames, party(3), bad, Scope::Creator) },
            Err(Error::Invalid)
        );
    }
    // 600 pages need two index frames.
    let id = unsafe { objects.create(&mut frames, party(3), 600, Scope::Creator) }.unwrap();
    assert_eq!(frames.frames_owned_by(3), 602);
    assert_eq!(frames.shared_frames(), 602);
    assert_eq!(objects.frames_in_custody_of(3), 602);
    let index = objects.resolve(id).unwrap();
    let info = objects.info(index).unwrap();
    assert_eq!(
        (info.state, info.pages, info.handles, info.mappings),
        (ObjectState::Live, 600, 1, 0)
    );
    assert_eq!(
        (info.creator, info.custodian, info.scope),
        (party(3), party(3), Scope::Creator)
    );
    let mut seen = Vec::new();
    for page in 0..600 {
        let frame = unsafe { objects.frame(index, page) }.unwrap();
        assert_eq!(
            frames.state(Frame(frame)),
            FrameState::Allocated(FrameOwner::SharedPage(3))
        );
        let bytes = unsafe { core::slice::from_raw_parts(frame as *const u8, PAGE_SIZE as usize) };
        assert!(bytes.iter().all(|&b| b == 0), "page {page} not zeroed");
        seen.push(frame);
    }
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 600);
    assert_eq!(unsafe { objects.frame(index, 600) }, None);
    // Too large for what is left: nothing changes.
    assert_eq!(
        unsafe { objects.create(&mut frames, party(4), 600, Scope::Creator) },
        Err(Error::NoMemory)
    );
    assert_eq!(frames.frames_owned_by(4), 0);
    assert_eq!(objects.counts(), (1, 0));
    let ended = unsafe { objects.release_handle(&mut frames, id) }.unwrap();
    assert_eq!((ended.reason, ended.frames), (EndReason::Unreferenced, 602));
    assert_eq!(objects.resolve(id), Err(Error::Stale));
    assert_eq!(objects.counts(), (0, 0));
    assert_eq!(frames.free_frames(), free);
    assert_eq!(frames.check_reclaimed(3), 0);
    // The slot is reused under a generation no old handle can name.
    let again = unsafe { objects.create(&mut frames, party(3), 1, Scope::Creator) }.unwrap();
    assert_eq!(again.index(), id.index());
    assert_eq!(again.generation(), id.generation() + 2);
    assert_eq!(objects.resolve(id), Err(Error::Stale));
}

#[test]
fn object_and_record_tables_are_bounded() {
    let (_arena, mut frames) = Arena::new(256);
    let mut objects = objects();
    let ids: Vec<MemoryId> = (0..MEM_OBJECTS)
        .map(|_| unsafe { objects.create(&mut frames, party(2), 1, Scope::Creator) }.unwrap())
        .collect();
    let owned = frames.frames_owned_by(2);
    assert_eq!(
        unsafe { objects.create(&mut frames, party(2), 1, Scope::Creator) },
        Err(Error::NoMemory)
    );
    assert_eq!(frames.frames_owned_by(2), owned);
    // 32 records per process, 256 in all.
    for n in 0..MEM_MAPPINGS as u64 {
        let mapper = party(10 + n / MEM_MAPPINGS_PER_PROCESS as u64);
        objects
            .add_mapping(
                ids[0].index(),
                mapper,
                0x1000 * n,
                0,
                1,
                PROT_READ,
                PROT_READ,
            )
            .unwrap();
    }
    assert_eq!(
        objects.can_map(ids[0].index(), party(10), 0, 1, PROT_READ, PROT_READ),
        Err(Error::NoMemory)
    );
    assert_eq!(
        objects.add_mapping(ids[1].index(), party(99), 0, 0, 1, PROT_READ, PROT_READ),
        Err(Error::NoMemory)
    );
    let record = objects.find(party(10), 0, 1).unwrap();
    unsafe { objects.remove_mapping(&mut frames, record) };
    // One global slot is free again, but pid 11 is still at its own bound.
    assert_eq!(
        objects.can_map(ids[0].index(), party(11), 0, 1, PROT_READ, PROT_READ),
        Err(Error::NoMemory)
    );
    objects
        .add_mapping(ids[0].index(), party(10), 0, 0, 1, PROT_READ, PROT_READ)
        .unwrap();
}

#[test]
fn a_failed_allocation_at_any_point_of_create_changes_nothing() {
    let (_arena, mut frames) = Arena::new(700);
    let mut objects = objects();
    let free = frames.free_frames();
    // 520 pages: two index frames, 522 allocations.
    for fail in 1..=522 {
        objects.fail_allocation = fail;
        assert_eq!(
            unsafe { objects.create(&mut frames, party(5), 520, Scope::Creator) },
            Err(Error::NoMemory),
            "allocation {fail}"
        );
        assert_eq!(frames.free_frames(), free, "allocation {fail}");
        assert_eq!(frames.frames_owned_by(5), 0);
        assert_eq!(objects.counts(), (0, 0));
    }
    objects.fail_allocation = 523;
    unsafe { objects.create(&mut frames, party(5), 520, Scope::Creator) }.unwrap();
}

#[test]
fn mapping_range_and_protection_are_checked_before_a_record_exists() {
    let (_arena, mut frames) = Arena::new(64);
    let mut objects = objects();
    let id = unsafe { objects.create(&mut frames, party(1), 4, Scope::Creator) }.unwrap();
    let i = id.index();
    let rw = PROT_READ | PROT_WRITE;
    for (first, pages, prot, max, expected) in [
        (0, 0, PROT_READ, rw, Error::Invalid),
        (0, 5, PROT_READ, rw, Error::Invalid),
        (4, 1, PROT_READ, rw, Error::Invalid),
        (3, 2, PROT_READ, rw, Error::Invalid),
        (u64::MAX, 2, PROT_READ, rw, Error::Invalid),
        (1, u64::MAX, PROT_READ, rw, Error::Invalid),
        (0, 1, PROT_WRITE, rw, Error::Invalid),
        (0, 1, 4, rw, Error::Invalid),
        (0, 1, 7, rw, Error::Invalid),
        (0, 1, 0x80, rw, Error::Invalid),
        (0, 1, rw, PROT_READ, Error::Rights),
        (0, 1, PROT_READ, 0, Error::Rights),
    ] {
        assert_eq!(
            objects.can_map(i, party(2), first, pages, prot, max),
            Err(expected),
            "{first} {pages} {prot} {max}"
        );
        assert_eq!(
            objects.add_mapping(i, party(2), 0x4000, first, pages, prot, max),
            Err(expected)
        );
    }
    assert_eq!(objects.counts(), (1, 0));
    objects
        .add_mapping(i, party(2), 0x4000, 3, 1, 0, PROT_READ)
        .unwrap();
}

#[test]
fn a_record_never_exceeds_the_maximum_fixed_when_it_was_made() {
    let (_arena, mut frames) = Arena::new(64);
    let mut objects = objects();
    let id = unsafe { objects.create(&mut frames, party(1), 2, Scope::Creator) }.unwrap();
    let rw = PROT_READ | PROT_WRITE;
    let reader = objects
        .add_mapping(id.index(), party(2), 0x4000, 0, 2, PROT_READ, PROT_READ)
        .unwrap();
    let writer = objects
        .add_mapping(id.index(), party(1), 0x4000, 0, 2, rw, rw)
        .unwrap();
    // No sequence of protections raises a read-only record to writable.
    for sequence in [[rw, 0, rw], [0, PROT_READ, rw], [PROT_READ, rw, rw]] {
        for protection in sequence {
            let result = objects.set_protection(reader, protection);
            if protection & PROT_WRITE != 0 {
                assert_eq!(result, Err(Error::Rights));
            } else {
                assert_eq!(result, Ok(()));
            }
            assert_eq!(objects.mapping(reader).unwrap().protection & PROT_WRITE, 0);
            assert_eq!(objects.mapping(reader).unwrap().max_protection, PROT_READ);
        }
    }
    for bad in [PROT_WRITE, 4, 5, 0xff] {
        let expected = if cfg!(feature = "executable-memory-experiment") && bad == 5 {
            Error::Rights
        } else {
            Error::Invalid
        };
        assert_eq!(objects.set_protection(writer, bad), Err(expected));
    }
    // No access and back: the record, the object and its frames are as before.
    let owned = frames.frames_owned_by(1);
    let frame = unsafe { objects.frame(id.index(), 1) };
    objects.set_protection(writer, 0).unwrap();
    objects.set_protection(writer, rw).unwrap();
    assert_eq!(frames.frames_owned_by(1), owned);
    assert_eq!(unsafe { objects.frame(id.index(), 1) }, frame);
    assert_eq!(objects.mapping(writer).unwrap().state, MappingState::Mapped);
}

#[test]
fn revoking_one_holder_leaves_every_other_record_and_the_object_alone() {
    let (_arena, mut frames) = Arena::new(64);
    let mut objects = objects();
    let id = unsafe { objects.create(&mut frames, party(1), 4, Scope::Creator) }.unwrap();
    let i = id.index();
    let rw = PROT_READ | PROT_WRITE;
    let m = objects
        .add_mapping(i, party(1), 0x10000, 0, 4, rw, rw)
        .unwrap();
    let b1 = objects
        .add_mapping(i, party(2), 0x20000, 0, 4, PROT_READ, PROT_READ)
        .unwrap();
    let b2 = objects
        .add_mapping(i, party(2), 0x30000, 1, 2, PROT_READ, PROT_READ)
        .unwrap();
    let c = objects
        .add_mapping(i, party(3), 0x20000, 0, 4, PROT_READ, PROT_READ)
        .unwrap();
    let other = unsafe { objects.create(&mut frames, party(1), 1, Scope::Creator) }.unwrap();
    let elsewhere = objects
        .add_mapping(other.index(), party(2), 0x50000, 0, 1, PROT_READ, PROT_READ)
        .unwrap();
    let before = (
        objects.mapping(m),
        objects.mapping(c),
        objects.mapping(elsewhere),
    );
    let owned = frames.frames_owned_by(1);
    let mut tombstoned = Vec::new();
    let count = objects.revoke(i, Holders::Only(party(2)), |mapping| {
        // The fence runs while the record still says mapped.
        assert_eq!(mapping.state, MappingState::Mapped);
        tombstoned.push((mapping.mapper, mapping.base));
    });
    assert_eq!(count, 2);
    assert_eq!(tombstoned, [(party(2), 0x20000), (party(2), 0x30000)]);
    for record in [b1, b2] {
        let mapping = objects.mapping(record).unwrap();
        assert_eq!(
            (mapping.state, mapping.protection),
            (MappingState::Revoked, 0)
        );
    }
    assert_eq!(
        (
            objects.mapping(m),
            objects.mapping(c),
            objects.mapping(elsewhere)
        ),
        before
    );
    assert_eq!(objects.info(i).unwrap().mappings, 4);
    assert_eq!(objects.info(i).unwrap().generation, id.generation());
    assert_eq!(frames.frames_owned_by(1), owned);
    assert_eq!(objects.resolve(id), Ok(i));
    // Revoked is terminal for a record: a second revoke finds nothing, and
    // the record cannot be re-protected into use.
    assert_eq!(objects.revoke(i, Holders::Only(party(2)), |_| panic!()), 0);
    assert_eq!(objects.set_protection(b1, PROT_READ), Err(Error::Invalid));
    // All-others spares exactly the caller.
    assert_eq!(objects.revoke(i, Holders::AllBut(party(1)), |_| {}), 1);
    assert_eq!(objects.mapping(m).unwrap().state, MappingState::Mapped);
    assert_eq!(objects.mapping(c).unwrap().state, MappingState::Revoked);
    assert_eq!(
        objects.mapping(elsewhere).unwrap().state,
        MappingState::Mapped
    );
    unsafe {
        objects.audit(&frames, |index| {
            u32::from(index == i || index == other.index())
        })
    }
    .unwrap();
}

#[test]
fn an_object_cannot_end_while_a_record_is_still_mapped() {
    let (_arena, mut frames) = Arena::new(64);
    let mut objects = objects();
    let id = unsafe { objects.create(&mut frames, party(1), 2, Scope::Creator) }.unwrap();
    let record = objects
        .add_mapping(id.index(), party(2), 0x4000, 0, 2, PROT_READ, PROT_READ)
        .unwrap();
    assert_eq!(
        unsafe { objects.end(&mut frames, id.index(), EndReason::CustodianEnded) },
        Err(Error::StillMapped)
    );
    assert_eq!(frames.frames_owned_by(1), 3);
    // The last handle going does not end it either while a record remains.
    assert_eq!(unsafe { objects.release_handle(&mut frames, id) }, None);
    assert_eq!(objects.info(id.index()).unwrap().state, ObjectState::Live);
    assert_eq!(frames.frames_owned_by(1), 3);
    // The last record going does.
    let ended = unsafe { objects.remove_mapping(&mut frames, record) }.unwrap();
    assert_eq!(ended.reason, EndReason::Unreferenced);
    assert_eq!(frames.frames_owned_by(1), 0);
    assert_eq!(objects.counts(), (0, 0));
}

#[test]
fn creator_scope_ends_the_object_under_two_mappers_and_the_slot_waits_for_them() {
    let (_arena, mut frames) = Arena::new(64);
    let mut objects = objects();
    let mut holders = Holders3::default();
    let id = unsafe { objects.create(&mut frames, party(1), 4, Scope::Creator) }.unwrap();
    holders.held.push((1, id));
    for pid in [2, 3] {
        objects.retain_handle(id);
        holders.held.push((pid, id));
        objects
            .add_mapping(id.index(), party(pid), 0x8000, 0, 4, PROT_READ, PROT_READ)
            .unwrap();
    }
    audit(&objects, &frames, &holders);
    let mut ended = Vec::new();
    let mut tombstoned = Vec::new();
    unsafe {
        objects.process_exit(
            &mut frames,
            party(1),
            |mapping| tombstoned.push(mapping.mapper.pid),
            |end| ended.push(end),
        )
    };
    holders.drop_all(&mut objects, &mut frames, 1);
    assert_eq!(tombstoned, [2, 3]);
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].reason, EndReason::CustodianEnded);
    assert_eq!((ended[0].frames, ended[0].mappings), (5, 2));
    assert_eq!(frames.check_reclaimed(1), 0);
    assert_eq!(frames.shared_frames(), 0);
    // Both peers: handle stale, record revoked, record still theirs.
    assert_eq!(objects.resolve(id), Err(Error::Stale));
    let info = objects.info(id.index()).unwrap();
    assert_eq!(
        (info.state, info.generation),
        (ObjectState::Dead, id.generation() + 1)
    );
    for pid in [2, 3] {
        let record = objects.find(party(pid), 0x8000, 4).unwrap();
        assert_eq!(
            objects.mapping(record).unwrap().state,
            MappingState::Revoked
        );
    }
    audit(&objects, &frames, &holders);
    exit(&mut objects, &mut frames, &mut holders, 2);
    assert_eq!(objects.counts(), (1, 1));
    audit(&objects, &frames, &holders);
    exit(&mut objects, &mut frames, &mut holders, 3);
    assert_eq!(objects.counts(), (0, 0));
    let again = unsafe { objects.create(&mut frames, party(9), 1, Scope::Creator) }.unwrap();
    assert_eq!(
        (again.index(), again.generation()),
        (id.index(), id.generation() + 2)
    );
}

#[test]
fn custody_of_a_creator_scoped_or_dead_object_cannot_change() {
    let (_arena, mut frames) = Arena::new(64);
    let mut objects = objects();
    let id = unsafe { objects.create(&mut frames, party(1), 2, Scope::Creator) }.unwrap();
    assert_eq!(
        unsafe { objects.set_custodian(&mut frames, id.index(), party(2)) },
        Err(Error::ScopeFixed)
    );
    assert_eq!(
        (frames.frames_owned_by(1), frames.frames_owned_by(2)),
        (3, 0)
    );
    assert_eq!(objects.info(id.index()).unwrap().custodian, party(1));
    let other = unsafe { objects.create(&mut frames, party(1), 2, Scope::Custodian) }.unwrap();
    objects.retain_handle(other);
    unsafe { objects.end(&mut frames, other.index(), EndReason::CustodianEnded) }.unwrap();
    assert_eq!(
        unsafe { objects.set_custodian(&mut frames, other.index(), party(2)) },
        Err(Error::Stale)
    );
    assert_eq!(
        unsafe { objects.set_custodian(&mut frames, id.index(), party(0)) },
        Err(Error::ScopeFixed)
    );
}

/// Design test C5. The state custodian != creator is built with the
/// internal primitive; the creator ends; the object, its frames, its other
/// mappings and their contents are intact; then the custodian ends and the
/// object ends. A kernel that keys the exit rule on `creator` fails here.
#[test]
fn an_object_in_another_custody_survives_its_creator_and_ends_with_its_custodian() {
    let (_arena, mut frames) = Arena::new(64);
    let mut objects = objects();
    let mut holders = Holders3::default();
    let (creator, keeper, a, b) = (1, 2, 3, 4);
    let id = unsafe { objects.create(&mut frames, party(creator), 3, Scope::Custodian) }.unwrap();
    let i = id.index();
    holders.held.push((creator, id));
    for pid in [a, b] {
        objects.retain_handle(id);
        holders.held.push((pid, id));
        objects
            .add_mapping(i, party(pid), 0x8000, 0, 3, PROT_READ, PROT_READ)
            .unwrap();
    }
    for page in 0..3 {
        let frame = unsafe { objects.frame(i, page) }.unwrap();
        unsafe { core::ptr::write_bytes(frame as *mut u8, 0xa0 + page as u8, PAGE_SIZE as usize) };
    }
    let listed: Vec<u64> = (0..3)
        .map(|p| unsafe { objects.frame(i, p) }.unwrap())
        .collect();
    let records = (
        objects.mapping(objects.find(party(a), 0x8000, 3).unwrap()),
        objects.mapping(objects.find(party(b), 0x8000, 3).unwrap()),
    );
    // The keeper holds no handle and maps nothing: custody is neither.
    let total = frames.allocated_frames();
    unsafe { objects.set_custodian(&mut frames, i, party(keeper)) }.unwrap();
    assert_eq!(frames.allocated_frames(), total);
    assert_eq!(
        (
            frames.frames_owned_by(creator as u32),
            frames.frames_owned_by(keeper as u32)
        ),
        (0, 4)
    );
    assert_eq!(frames.shared_frames(), 4);
    let info = objects.info(i).unwrap();
    assert_eq!(
        (info.creator, info.custodian),
        (party(creator), party(keeper))
    );
    assert_eq!((info.handles, info.mappings), (3, 2));
    audit(&objects, &frames, &holders);

    // The creator ends. It is custodian of nothing, so nothing of the
    // object changes.
    let mut ended = Vec::new();
    unsafe {
        objects.process_exit(
            &mut frames,
            party(creator),
            |_| panic!("a mapping was revoked because the creator ended"),
            |end| ended.push(end),
        )
    };
    holders.drop_all(&mut objects, &mut frames, creator);
    assert!(ended.is_empty(), "the object ended with its creator");
    assert_eq!(frames.check_reclaimed(creator as u32), 0);
    assert_eq!(objects.resolve(id), Ok(i));
    assert_eq!(frames.frames_owned_by(keeper as u32), 4);
    let now: Vec<u64> = (0..3)
        .map(|p| unsafe { objects.frame(i, p) }.unwrap())
        .collect();
    assert_eq!(now, listed);
    for (page, &frame) in listed.iter().enumerate() {
        let bytes = unsafe { core::slice::from_raw_parts(frame as *const u8, PAGE_SIZE as usize) };
        assert!(bytes.iter().all(|&byte| byte == 0xa0 + page as u8));
    }
    assert_eq!(
        (
            objects.mapping(objects.find(party(a), 0x8000, 3).unwrap()),
            objects.mapping(objects.find(party(b), 0x8000, 3).unwrap()),
        ),
        records
    );
    audit(&objects, &frames, &holders);

    // The custodian ends: now the object ends, whoever still maps it.
    let mut tombstoned = Vec::new();
    unsafe {
        objects.process_exit(
            &mut frames,
            party(keeper),
            |mapping| tombstoned.push(mapping.mapper.pid),
            |end| ended.push(end),
        )
    };
    assert_eq!(tombstoned, [a, b]);
    assert_eq!(ended.len(), 1);
    assert_eq!(
        (ended[0].reason, ended[0].custodian),
        (EndReason::CustodianEnded, party(keeper))
    );
    assert_eq!(frames.check_reclaimed(keeper as u32), 0);
    assert_eq!(objects.resolve(id), Err(Error::Stale));
    audit(&objects, &frames, &holders);
    exit(&mut objects, &mut frames, &mut holders, a);
    exit(&mut objects, &mut frames, &mut holders, b);
    assert_eq!(objects.counts(), (0, 0));
    assert_eq!(frames.allocated_frames(), 0);
}

#[cfg(feature = "frame-admission-core")]
#[test]
fn custody_change_is_refused_at_the_new_custodians_limit_with_nothing_changed() {
    let (_arena, mut frames) = Arena::new(64);
    let mut objects = objects();
    frames.admit(1, 16).unwrap();
    frames.admit(2, 4).unwrap();
    let id = unsafe { objects.create(&mut frames, party(1), 4, Scope::Custodian) }.unwrap();
    assert_eq!(frames.reservation(1), Some((16, 5)));
    // Five frames (four data, one index) do not fit a reservation of four.
    assert_eq!(
        unsafe { objects.set_custodian(&mut frames, id.index(), party(2)) },
        Err(Error::NoMemory)
    );
    assert_eq!(frames.reservation(1), Some((16, 5)));
    assert_eq!(frames.reservation(2), Some((4, 0)));
    assert_eq!(objects.info(id.index()).unwrap().custodian, party(1));
    assert!(frames.admission_accounting().consistent);
    frames.admit(3, 5).unwrap();
    unsafe { objects.set_custodian(&mut frames, id.index(), party(3)) }.unwrap();
    assert_eq!(frames.reservation(1), Some((16, 0)));
    assert_eq!(frames.reservation(3), Some((5, 5)));
    assert!(frames.admission_accounting().consistent);
    unsafe { objects.audit(&frames, |_| 1) }.unwrap();
    // Create at the reservation limit: exactly fits, one more does not.
    assert_eq!(
        unsafe { objects.create(&mut frames, party(2), 4, Scope::Creator) },
        Err(Error::NoMemory)
    );
    unsafe { objects.create(&mut frames, party(2), 3, Scope::Creator) }.unwrap();
    assert_eq!(frames.reservation(2), Some((4, 4)));
}

struct Rng(u64);
impl Rng {
    fn next(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// Three processes create, grant, map, protect, revoke, unmap, close, change
/// custody and end in a random order; the accounting invariants hold after
/// every step, and at the end nothing is left.
#[test]
fn accounting_invariants_hold_after_every_step_of_a_random_three_process_sequence() {
    let (_arena, mut frames) = Arena::new(512);
    let mut objects = objects();
    let mut holders = Holders3::default();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut alive = [true; 3];
    let rw = PROT_READ | PROT_WRITE;
    for step in 0..6000 {
        let pid = 1 + rng.next(3);
        if !alive[pid as usize - 1] {
            // A new incarnation under the same number would confuse the
            // fixture's identities; revive only when everything it held is gone.
            alive[pid as usize - 1] = true;
            continue;
        }
        let mine: Vec<MemoryId> = holders
            .held
            .iter()
            .filter(|(p, _)| *p == pid)
            .map(|(_, id)| *id)
            .collect();
        let pick = |rng: &mut Rng, ids: &[MemoryId]| ids[rng.next(ids.len() as u64) as usize];
        match rng.next(11) {
            0 | 1 => {
                let scope = if rng.next(3) == 0 {
                    Scope::Custodian
                } else {
                    Scope::Creator
                };
                if let Ok(id) =
                    unsafe { objects.create(&mut frames, party(pid), 1 + rng.next(40), scope) }
                {
                    holders.held.push((pid, id));
                }
            }
            2 if !mine.is_empty() => {
                // Grant: another process comes to hold the same issue.
                let id = pick(&mut rng, &mine);
                let to = 1 + rng.next(3);
                if alive[to as usize - 1] {
                    objects.retain_handle(id);
                    holders.held.push((to, id));
                }
            }
            3 | 4 if !mine.is_empty() => {
                let id = pick(&mut rng, &mine);
                if let Ok(index) = objects.resolve(id) {
                    let pages = u64::from(objects.info(index).unwrap().pages);
                    let first = rng.next(pages);
                    let count = 1 + rng.next(pages - first);
                    let max = if rng.next(2) == 0 { rw } else { PROT_READ };
                    let base = 0x10_0000 * (step as u64 + 1);
                    let _ =
                        objects.add_mapping(index, party(pid), base, first, count, PROT_READ, max);
                }
            }
            5 => {
                if let Some(record) = objects.any_record_of(party(pid)) {
                    let _ =
                        objects.set_protection(record, [0, PROT_READ, rw][rng.next(3) as usize]);
                    let mapping = objects.mapping(record).unwrap();
                    assert_eq!(mapping.protection & !mapping.max_protection, 0);
                }
            }
            6 => {
                if let Some(record) = objects.any_record_of(party(pid)) {
                    unsafe { objects.remove_mapping(&mut frames, record) };
                }
            }
            7 if !mine.is_empty() => {
                let id = pick(&mut rng, &mine);
                if let Ok(index) = objects.resolve(id) {
                    let victim = party(1 + rng.next(3));
                    let holders_scope = if rng.next(2) == 0 {
                        Holders::Only(victim)
                    } else {
                        Holders::AllBut(party(pid))
                    };
                    objects.revoke(index, holders_scope, |_| {});
                }
            }
            8 if !mine.is_empty() => {
                let id = pick(&mut rng, &mine);
                let at = holders.held.iter().position(|h| *h == (pid, id)).unwrap();
                holders.held.swap_remove(at);
                unsafe { objects.release_handle(&mut frames, id) };
            }
            9 if !mine.is_empty() => {
                let id = pick(&mut rng, &mine);
                if let Ok(index) = objects.resolve(id) {
                    let to = 1 + rng.next(3);
                    if alive[to as usize - 1] {
                        let before = objects.info(index).unwrap();
                        let result =
                            unsafe { objects.set_custodian(&mut frames, index, party(to)) };
                        let after = objects.info(index).unwrap();
                        assert_eq!(result.is_ok(), before.scope == Scope::Custodian);
                        assert_eq!(
                            (after.handles, after.mappings),
                            (before.handles, before.mappings)
                        );
                    }
                }
            }
            10 if rng.next(8) == 0 => {
                exit(&mut objects, &mut frames, &mut holders, pid);
                alive[pid as usize - 1] = false;
            }
            _ => {}
        }
        audit(&objects, &frames, &holders);
        for pid in 1..=3u64 {
            // Nothing but objects allocates here, so a PID's whole charge
            // is the objects in its custody (A3), whoever created them.
            assert_eq!(
                frames.frames_owned_by(pid as u32),
                objects.frames_in_custody_of(pid),
                "step {step} pid {pid}"
            );
        }
    }
    for pid in 1..=3 {
        exit(&mut objects, &mut frames, &mut holders, pid);
    }
    audit(&objects, &frames, &holders);
    assert_eq!(objects.counts(), (0, 0));
    assert_eq!((frames.shared_frames(), frames.allocated_frames()), (0, 0));
}
