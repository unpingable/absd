//! Bounded, fail-closed ownership of an unpublished staged child.

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Busy,
    Incomplete,
}

pub const CHUNK_BYTES: usize = crate::syscall::SPAWN_CHUNK_BYTES;
pub const IMAGE_BYTES: usize = crate::syscall::MAX_SPAWN_IMAGE_BYTES as usize;

/// Exact participants of one unpublished construction. Validation is made
/// under scheduler serialization before every retained-stage operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConstructionIdentity {
    pub constructor: crate::process::Identity,
    pub child: crate::process::Identity,
}
impl ConstructionIdentity {
    pub fn valid(&self, table: &crate::process::ProcessTable, current: usize) -> bool {
        let Some(parent) = table.entries.get(current) else {
            return false;
        };
        if self.constructor.pid == 0
            || self.constructor.incarnation == 0
            || self.child.pid == 0
            || self.child.incarnation == 0
            || parent.identity() != self.constructor
            || parent.pending_end.is_some()
            || parent.stop != crate::process::StopState::Active
            || !matches!(
                parent.state,
                crate::process::ProcessState::Running
                    | crate::process::ProcessState::Runnable
                    | crate::process::ProcessState::Waiting
            )
        {
            return false;
        }
        let Some(index) = table.slot_of(self.child.pid) else {
            return false;
        };
        let child = &table.entries[index];
        child.identity() == self.child
            && child.parent == self.constructor.pid
            && table.can_publish(self.child.pid)
    }
}

pub struct Stage<T> {
    pub token: u64,
    pub resource: T,
    length: usize,
    next: usize,
}
pub struct Slot<T>(Option<Stage<T>>);

impl<T> Slot<T> {
    pub const fn new() -> Self {
        Self(None)
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }
    pub fn has_resource(&self, predicate: impl FnOnce(&T) -> bool) -> bool {
        self.0
            .as_ref()
            .is_some_and(|stage| predicate(&stage.resource))
    }
    /// Checked mutation retains ownership on a mismatched peer token.
    pub fn get_mut(&mut self, token: u64) -> Result<&mut Stage<T>, Error> {
        self.0
            .as_mut()
            .filter(|stage| stage.token == token)
            .ok_or(Error::Invalid)
    }
    pub fn clear(&mut self) {
        self.0 = None;
    }
    pub fn admit(&mut self) -> Result<(), Error> {
        if self.0.take().is_some() {
            Err(Error::Busy)
        } else {
            Ok(())
        }
    }
    pub fn put(&mut self, stage: Stage<T>) {
        self.0 = Some(stage);
    }
    /// Validate a peer's token without consuming the constructor's stage.
    /// Authentication of that peer is the caller's responsibility.
    pub fn get(&self, token: u64) -> Result<&Stage<T>, Error> {
        self.0
            .as_ref()
            .filter(|stage| stage.token == token)
            .ok_or(Error::Invalid)
    }
    pub fn take(&mut self, token: u64) -> Result<Stage<T>, Error> {
        self.get(token)?;
        Ok(self.0.take().expect("validated stage disappeared"))
    }
}
impl<T> Default for Slot<T> {
    fn default() -> Self {
        Self::new()
    }
}
impl<T> Stage<T> {
    pub fn declared(token: u64, length: usize, resource: T) -> Result<Self, Error> {
        if token == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            token,
            resource,
            length,
            next: 0,
        })
    }

    pub fn new(token: u64, length: usize, resource: T) -> Result<Self, Error> {
        if token == 0 || length == 0 || length > IMAGE_BYTES {
            return Err(Error::Invalid);
        }
        Ok(Self {
            token,
            resource,
            length,
            next: 0,
        })
    }
    pub fn load(
        mut self,
        offset: usize,
        bytes: usize,
        copy: impl FnOnce(&mut T) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let end = offset.checked_add(bytes).ok_or(Error::Invalid)?;
        if offset != self.next || bytes == 0 || bytes > CHUNK_BYTES || end > self.length {
            return Err(Error::Invalid);
        }
        copy(&mut self.resource)?;
        self.next = end;
        Ok(self)
    }
    /// Declared content uses its own per-region offset. The shared stage
    /// still counts every copied byte against the total accepted at BEGIN.
    pub fn load_next(
        self,
        bytes: usize,
        copy: impl FnOnce(&mut T) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let offset = self.next;
        self.load(offset, bytes, copy)
    }
    /// Inspect reserve/commit readiness without taking or aborting ownership.
    pub fn is_complete(&self) -> bool {
        self.next == self.length
    }
    pub fn complete(self) -> Result<T, Error> {
        if !self.is_complete() {
            return Err(Error::Incomplete);
        }
        Ok(self.resource)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, rc::Rc};
    struct Resource(Rc<Cell<usize>>);
    impl Drop for Resource {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }
    fn stage(length: usize, live: &Rc<Cell<usize>>) -> Stage<Resource> {
        live.set(live.get() + 1);
        Stage::new(7, length, Resource(live.clone())).unwrap()
    }
    #[test]
    fn readiness_inspection_preserves_stage_and_does_not_admit_partial_load() {
        let live = Rc::new(Cell::new(0));
        let mut slot = Slot::new();
        slot.put(stage(3, &live));
        assert!(!slot.get(7).unwrap().is_complete());
        assert!(slot.get(8).is_err());
        assert_eq!(live.get(), 1);
        let partial = slot.take(7).unwrap().load(0, 2, |_| Ok(())).unwrap();
        slot.put(partial);
        assert!(!slot.get(7).unwrap().is_complete());
        assert_eq!(live.get(), 1);
        let ready = slot.take(7).unwrap().load(2, 1, |_| Ok(())).unwrap();
        slot.put(ready);
        assert!(slot.get(7).unwrap().is_complete());
        assert!(slot.get(7).unwrap().is_complete());
        assert_eq!(live.get(), 1);
        drop(slot.take(7).unwrap().complete().unwrap());
        assert_eq!(live.get(), 0);
    }
    #[test]
    fn every_bad_chunk_drops_the_unpublished_child() {
        let live = Rc::new(Cell::new(0));
        for (offset, bytes) in [(1, 1), (0, 0), (0, 65537), (0, 100001), (usize::MAX, 2)] {
            let result = stage(100000, &live).load(offset, bytes, |_| panic!("invalid copy"));
            assert!(result.is_err());
            assert_eq!(live.get(), 0);
        }
        for offset in [0, 1, 65535, 65537] {
            let s = stage(100000, &live).load(0, 65536, |_| Ok(())).unwrap();
            assert!(
                s.load(offset, 1, |_| panic!("duplicate/overlap/gap copy"))
                    .is_err()
            );
            assert_eq!(live.get(), 0);
        }
    }
    #[test]
    fn incomplete_commit_abort_death_and_copy_failure_release() {
        let live = Rc::new(Cell::new(0));
        assert!(stage(100000, &live).complete().is_err());
        assert_eq!(live.get(), 0);
        assert!(
            stage(100000, &live)
                .load(0, 1, |_| Err(Error::Invalid))
                .is_err()
        );
        assert_eq!(live.get(), 0);
        for _ in 0..2 {
            let mut slot = Slot::new();
            slot.put(stage(100000, &live).load(0, 1, |_| Ok(())).unwrap());
            slot.clear();
            assert_eq!(live.get(), 0);
        }
    }
    #[test]
    fn declared_stage_may_have_no_content_and_still_requires_a_token() {
        let live = Rc::new(Cell::new(0));
        live.set(1);
        let stage = Stage::declared(7, 0, Resource(live.clone())).unwrap();
        assert!(stage.is_complete());
        assert_eq!(live.get(), 1);
        drop(stage);
        assert_eq!(live.get(), 0);
        live.set(1);
        assert!(Stage::declared(0, 0, Resource(live.clone())).is_err());
        assert_eq!(live.get(), 0);
    }
    #[test]
    fn second_begin_and_wrong_or_stale_token_clear_only_own_slot() {
        let live = Rc::new(Cell::new(0));
        let mut a = Slot::new();
        let mut b = Slot::new();
        a.put(stage(10, &live));
        b.put(stage(10, &live));
        assert_eq!(a.admit(), Err(Error::Busy));
        assert_eq!(live.get(), 1);
        assert!(a.take(7).is_err());
        assert!(b.take(8).is_err());
        assert_eq!(live.get(), 1);
        b.clear();
        assert_eq!(live.get(), 0);
        a.admit().unwrap();
        a.put(stage(10, &live));
        drop(a.take(7).unwrap());
        assert!(a.take(7).is_err());
        assert_eq!(live.get(), 0);
    }
    #[test]
    fn peer_lookup_preserves_current_stage_for_stale_foreign_and_zero_tokens() {
        let live = Rc::new(Cell::new(0));
        let mut slot = Slot::new();
        assert!(slot.get(7).is_err());
        slot.put(stage(10, &live));
        for token in [0, 6, 8, u64::MAX] {
            assert!(slot.get(token).is_err());
            assert_eq!(live.get(), 1);
        }
        assert_eq!(slot.get(7).unwrap().token, 7);
        assert_eq!(slot.get(7).unwrap().token, 7);
        assert_eq!(live.get(), 1);
        drop(slot.take(7).unwrap());
        assert_eq!(live.get(), 0);
        assert!(slot.get(7).is_err());
        slot.put(stage(10, &live));
        slot.clear();
        assert!(slot.get(7).is_err());
        assert_eq!(live.get(), 0);
    }
    #[test]
    fn checked_mutable_lookup_never_consumes_a_foreign_or_newer_stage() {
        let live = Rc::new(Cell::new(0));
        let mut slot = Slot::new();
        assert!(slot.get_mut(7).is_err());
        slot.put(stage(10, &live));
        for token in [0, 6, 8, u64::MAX] {
            assert!(slot.get_mut(token).is_err());
            assert_eq!(live.get(), 1);
        }
        assert_eq!(slot.get_mut(7).unwrap().token, 7);
        assert_eq!(slot.get(7).unwrap().token, 7);
        drop(slot.take(7).unwrap());
        assert_eq!(live.get(), 0);
    }
    #[test]
    fn complete_large_image_moves_resource_only_after_last_byte() {
        let live = Rc::new(Cell::new(0));
        let length = (33 << 20) + 17;
        let mut s = stage(length, &live);
        let mut offset = 0;
        while offset < length {
            let n = CHUNK_BYTES.min(length - offset);
            s = s.load(offset, n, |_| Ok(())).unwrap();
            offset += n;
        }
        let resource = s.complete().unwrap();
        assert_eq!(live.get(), 1);
        drop(resource);
        assert_eq!(live.get(), 0);
    }
    #[test]
    fn bad_admission_and_resource_exhaustion_drop_the_resource() {
        let live = Rc::new(Cell::new(1));
        assert!(Stage::new(7, IMAGE_BYTES + 1, Resource(live.clone())).is_err());
        assert_eq!(live.get(), 0);
        live.set(1);
        assert!(Stage::new(0, 1, Resource(live.clone())).is_err());
        assert_eq!(live.get(), 0);
        let mut slot: Slot<Resource> = Slot::new();
        slot.admit().unwrap();
        // Allocation failure produces no resource and leaves the admitted slot empty.
        assert!(slot.take(7).is_err());
    }
}

/// An ELF prefix is read against the declared whole-file length. Parsing must
/// never invent missing program headers; construction may zero file payload.
pub struct PrefixImage<'a, S: crate::elf::ImageSource + ?Sized> {
    pub prefix: &'a S,
    pub length: usize,
    pub zero_payload: bool,
}
impl<S: crate::elf::ImageSource + ?Sized> crate::elf::ImageSource for PrefixImage<'_, S> {
    fn len(&self) -> usize {
        self.length
    }
    fn read(&self, offset: usize, out: &mut [u8]) -> Result<(), crate::elf::ElfError> {
        let end = offset
            .checked_add(out.len())
            .ok_or(crate::elf::ElfError::Unreadable)?;
        if end > self.length {
            return Err(crate::elf::ElfError::Unreadable);
        }
        if end <= self.prefix.len() {
            return self.prefix.read(offset, out);
        }
        if !self.zero_payload {
            return Err(crate::elf::ElfError::Unreadable);
        }
        out.fill(0);
        Ok(())
    }
}

/// Visit each file-backed intersection, at most one destination page per call.
/// The source offset is relative to this chunk. BSS and file padding are ignored.
pub fn copy_chunk<E>(
    image: &crate::elf::Image,
    offset: usize,
    bytes: usize,
    mut copy: impl FnMut(usize, u64, usize) -> Result<(), E>,
) -> Result<(), E> {
    let end = offset + bytes; // checked by Stage::load, or the parsed ImageSource length
    for segment in &image.segments[..image.segment_count] {
        let start = offset.max(segment.offset);
        let stop = end.min(segment.offset + segment.file_size);
        let mut at = start;
        while at < stop {
            let address = segment.virtual_address + (at - segment.offset) as u64;
            let take = ((4096 - (address & 4095)) as usize).min(stop - at);
            copy(at - offset, address, take)?;
            at += take;
        }
    }
    Ok(())
}

#[cfg(test)]
mod loader_tests {
    use super::*;
    use crate::elf::{self, ImageSource};
    #[test]
    fn prefix_parses_large_file_but_never_missing_headers() {
        let mut header = std::vec![0u8;120];
        header[..8].copy_from_slice(&[127, b'E', b'L', b'F', 2, 1, 1, 0]);
        header[16..18].copy_from_slice(&2u16.to_le_bytes());
        header[18..20].copy_from_slice(&crate::arch::ELF_MACHINE.to_le_bytes());
        header[20..24].copy_from_slice(&1u32.to_le_bytes());
        header[24..32].copy_from_slice(&crate::layout::USER_IMAGE_MIN.to_le_bytes());
        header[32..40].copy_from_slice(&64u64.to_le_bytes());
        header[54..56].copy_from_slice(&56u16.to_le_bytes());
        header[56] = 1;
        header[64..68].copy_from_slice(&1u32.to_le_bytes());
        header[68] = 5;
        header[72..80].copy_from_slice(&4096u64.to_le_bytes());
        header[80..88].copy_from_slice(&crate::layout::USER_IMAGE_MIN.to_le_bytes());
        header[96..104].copy_from_slice(&(33u64 << 20).to_le_bytes());
        header[104..112].copy_from_slice(&(33u64 << 20).to_le_bytes());
        header[112..120].copy_from_slice(&4096u64.to_le_bytes());
        let source = PrefixImage {
            prefix: &header[..],
            length: (33 << 20) + 4096,
            zero_payload: false,
        };
        let image = elf::parse_source(&source).unwrap();
        assert!(crate::frame_geometry::construction_frames(&image).is_some());
        let mut page = [1; 4096];
        assert!(source.read(4096, &mut page).is_err());
        let source = PrefixImage {
            zero_payload: true,
            ..source
        };
        source.read(4096, &mut page).unwrap();
        assert_eq!(page, [0; 4096]);
        let truncated = PrefixImage {
            prefix: &header[..119],
            length: source.length,
            zero_payload: false,
        };
        assert_eq!(
            elf::parse_source(&truncated),
            Err(elf::ElfError::Unreadable)
        );
    }
    #[test]
    fn page_scatter_ignores_padding_and_bss_and_preserves_unaligned_bytes() {
        let mut image = elf::Image {
            entry: 0,
            segments: [elf::LoadSegment::EMPTY; 8],
            segment_count: 2,
        };
        image.segments[0] = elf::LoadSegment {
            offset: 3,
            virtual_address: 4093,
            file_size: 9,
            memory_size: 20,
            flags: 5,
            alignment: 1,
        };
        image.segments[1] = elf::LoadSegment {
            offset: 5,
            virtual_address: 8192,
            file_size: 4,
            memory_size: 8,
            flags: 4,
            alignment: 1,
        };
        let input: std::vec::Vec<_> = (0u8..20).collect();
        let mut output = std::vec![0u8;9000];
        for offset in (0..20).step_by(4) {
            copy_chunk(&image, offset, 4, |src, va, n| -> Result<(), ()> {
                assert!(n <= 4096 - (va as usize & 4095));
                output[va as usize..va as usize + n]
                    .copy_from_slice(&input[offset + src..offset + src + n]);
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(&output[4093..4102], &input[3..12]);
        assert_eq!(&output[8192..8196], &input[5..9]);
        assert!(output[4102..4113].iter().all(|b| *b == 0));
        assert_eq!(output[4092], 0);
        assert!(copy_chunk(&image, 3, 1, |_, _, _| Err::<(), _>("copy failed")).is_err());
    }
}
