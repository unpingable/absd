//! Validation and load progress for a bounded, userspace-declared image.

use crate::{layout, regions};
use absd_abi::declared_image as wire;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    NoMemory,
    Full,
    Incomplete,
}

pub struct Declaration {
    begin: wire::Begin,
    plan: regions::RegionPlan,
    descriptors: [wire::Region; regions::MAX_REGIONS],
    loaded: [u64; regions::MAX_REGIONS],
}

/// The frame reservation BEGIN creates for the child, if any. The field is
/// private and `Declaration::reservation` is the only maker, so construction
/// cannot reserve a caller-chosen budget without an answer about authority.
#[derive(Debug, Eq, PartialEq)]
pub struct Reservation(Option<usize>);

/// A declared BEGIN by a caller that may not reserve frames, in a build where
/// children are reserved. `ERROR_NOT_ADMITTED` at the call boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unauthorized;

impl Reservation {
    pub fn frames(&self) -> Option<usize> {
        self.0
    }

    /// Admits the reservation for the just-claimed child `pid`; a declaration
    /// without one leaves the allocator untouched.
    #[cfg(feature = "frame-admission-core")]
    pub fn admit(
        self,
        frames: &mut crate::memory::FrameAllocator,
        pid: u32,
    ) -> Result<(), crate::memory::AdmissionError> {
        match self.0 {
            Some(total) => frames.admit(pid, total),
            None => Ok(()),
        }
    }
}

impl Declaration {
    /// Accounted low-base construction can hold only the backing committed
    /// by its validated region plan. The wire budget cannot enlarge it.
    #[cfg(all(feature = "low-region", feature = "frame-admission-v0"))]
    pub fn accounted_reservation(&self) -> Result<Reservation, Error> {
        if !self.plan.low() {
            return Err(Error::Invalid);
        }
        let frames = self
            .plan
            .charge(regions::ChargeScope::Declared)
            .ok()
            .and_then(|frames| frames.total())
            .ok_or(Error::NoMemory)?;
        Ok(Reservation(Some(frames)))
    }

    /// `frame_budget` is the caller's own number. Where the build reserves
    /// frames for children (`frame-admission-core`), a reservation withholds
    /// idle frames from every other owner, so only a caller holding the
    /// build's frame-admission authority gets one and anyone else is refused
    /// before anything is created: a child constructed without its
    /// reservation would only fail later, mid-run. A build with no
    /// reservations has nothing to authorize; the budget stays the upper
    /// bound validation made it.
    pub fn reservation(&self, caller_may_admit: bool) -> Result<Reservation, Unauthorized> {
        if caller_may_admit {
            // A budget beyond the address width cannot be admitted either way.
            let frames = usize::try_from(self.begin.frame_budget).unwrap_or(usize::MAX);
            Ok(Reservation(Some(frames)))
        } else if cfg!(feature = "frame-admission-core") {
            Err(Unauthorized)
        } else {
            Ok(Reservation(None))
        }
    }

    /// Whether this kernel build knows a BEGIN version at all. The syscall
    /// asks this straight after decoding, before it reads the caller's
    /// descriptors, so a kernel without low-base roots refuses version 2
    /// exactly where it refused it before the version existed.
    pub fn version_known(version: u64) -> bool {
        version == wire::VERSION
            || version == wire::VERSION_LOW_BASE && cfg!(feature = "low-region")
    }

    pub fn validate(begin: wire::Begin, descriptors: &[wire::Region]) -> Result<Self, Error> {
        if descriptors.is_empty()
            || descriptors.len() > regions::MAX_REGIONS
            || begin.region_count != descriptors.len() as u64
        {
            return Err(Error::Invalid);
        }
        let ordinary = begin.supervision == 0 && begin.foreign_wire_version == 0;
        let supervised =
            begin.supervision & !(wire::SUPERVISION_CAPABILITY | wire::SUPERVISION_RIGHTS) == 0
                && begin.supervision & wire::SUPERVISION_CAPABILITY != 0
                && begin.supervision & wire::RIGHT_FOREIGN != 0
                && (begin.foreign_wire_version == 2
                    || absd_abi::foreign::ForeignSelector::decode(begin.foreign_wire_version)
                        .is_some_and(|selector| {
                            crate::foreign::convention_supported(selector.convention)
                        }));
        if !ordinary && !supervised {
            return Err(Error::Invalid);
        }
        // A low-base image is an explicit, supervised declaration on a
        // kernel built for it. Version 1 never reaches the low constructor,
        // so its regions cannot leave the ordinary user region.
        let low = match begin.version {
            wire::VERSION => false,
            wire::VERSION_LOW_BASE if cfg!(feature = "low-region") && supervised => true,
            _ => return Err(Error::Invalid),
        };
        let (minimum, limit) = if low {
            (layout::LOW_REGION_MIN, layout::LOW_REGION_END)
        } else {
            (layout::USER_REGION_BASE, layout::USER_REGION_END)
        };
        if begin.initial_thread_pointer != 0
            && !(minimum..limit).contains(&begin.initial_thread_pointer)
        {
            return Err(Error::Invalid);
        }
        let mut plan = regions::RegionPlan::EMPTY;
        let mut stored = [wire::Region::EMPTY; regions::MAX_REGIONS];
        for (index, descriptor) in descriptors.iter().copied().enumerate() {
            let permissions = match descriptor.permissions {
                wire::Permissions::NONE => regions::Permissions::NONE,
                wire::Permissions::READ => regions::Permissions::READ,
                wire::Permissions::READ_WRITE => regions::Permissions::READ_WRITE,
                wire::Permissions::READ_EXECUTE => regions::Permissions::READ_EXECUTE,
                _ => return Err(Error::Invalid),
            };
            let kind = match descriptor.kind {
                wire::Kind::Image => regions::Kind::Image,
                wire::Kind::Stack => regions::Kind::Stack,
                wire::Kind::Heap => regions::Kind::Heap,
                wire::Kind::Anonymous => regions::Kind::Anonymous,
                wire::Kind::Guard => regions::Kind::Guard,
            };
            let construct = if low {
                regions::Region::new_low
            } else {
                regions::Region::new
            };
            let region = construct(
                descriptor.start,
                descriptor.end,
                descriptor.initial_start,
                permissions,
                kind,
            )
            .map_err(|_| Error::Invalid)?;
            if descriptor.content_bytes == 0 {
                if descriptor.content_address != 0 {
                    return Err(Error::Invalid);
                }
            } else {
                let content_end = descriptor
                    .content_address
                    .checked_add(descriptor.content_bytes)
                    .ok_or(Error::Invalid)?;
                if descriptor.content_address < descriptor.initial_start
                    || content_end > descriptor.end
                {
                    return Err(Error::Invalid);
                }
            }
            plan.insert(region).map_err(|error| match error {
                regions::Error::Full => Error::Full,
                _ => Error::Invalid,
            })?;
            stored[index] = descriptor;
        }
        if !plan.regions().iter().any(|region| {
            region.permissions().executable()
                && (region.start()..region.end()).contains(&begin.entry)
        }) {
            return Err(Error::Invalid);
        }
        if !plan.regions().iter().any(|region| {
            region.kind() == regions::Kind::Stack
                && region.permissions().writable()
                && begin.stack_pointer >= region.initial_start()
                && (region.start()..region.end()).contains(&begin.stack_pointer)
                && begin.stack_pointer.is_multiple_of(16)
        }) {
            return Err(Error::Invalid);
        }
        let charge = plan
            .charge(regions::ChargeScope::Declared)
            .and_then(|charge| charge.total().ok_or(regions::Error::Overflow))
            .map_err(|_| Error::NoMemory)?;
        if charge as u64 > begin.frame_budget {
            return Err(Error::NoMemory);
        }
        Ok(Self {
            begin,
            plan,
            descriptors: stored,
            loaded: [0; regions::MAX_REGIONS],
        })
    }

    pub fn plan(&self) -> &regions::RegionPlan {
        &self.plan
    }

    pub fn begin(&self) -> wire::Begin {
        self.begin
    }

    pub fn content_len(&self) -> usize {
        self.descriptors[..self.plan.regions().len()]
            .iter()
            .map(|descriptor| descriptor.content_bytes as usize)
            .sum()
    }

    pub fn load(
        &mut self,
        request: wire::Load,
        copy: impl FnOnce(&wire::Region, u64) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let index = usize::try_from(request.region_index).map_err(|_| Error::Invalid)?;
        if index >= self.plan.regions().len() || request.content_offset != self.loaded[index] {
            return Err(Error::Invalid);
        }
        let end = request
            .content_offset
            .checked_add(request.bytes)
            .ok_or(Error::Invalid)?;
        if request.bytes == 0
            || request.bytes > wire::MAX_LOAD_BYTES
            || end > self.descriptors[index].content_bytes
        {
            return Err(Error::Invalid);
        }
        copy(&self.descriptors[index], request.source_address)?;
        self.loaded[index] = end;
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.plan
            .regions()
            .iter()
            .enumerate()
            .all(|(index, region)| {
                let _ = region;
                self.loaded[index] == self.descriptor(index).content_bytes
            })
    }

    fn descriptor(&self, index: usize) -> wire::Region {
        self.descriptors[index]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> wire::Region {
        wire::Region {
            start: layout::USER_IMAGE_MIN,
            end: layout::USER_IMAGE_MIN + 4096,
            initial_start: layout::USER_IMAGE_MIN,
            permissions: wire::Permissions::READ_EXECUTE,
            kind: wire::Kind::Image,
            content_address: layout::USER_IMAGE_MIN + 3,
            content_bytes: 5,
        }
    }

    fn stack() -> wire::Region {
        wire::Region {
            start: layout::USER_STACK_TOP - 32 * 4096,
            end: layout::USER_STACK_TOP,
            initial_start: layout::USER_STACK_TOP - 32 * 4096,
            permissions: wire::Permissions::READ_WRITE,
            kind: wire::Kind::Stack,
            content_address: 0,
            content_bytes: 0,
        }
    }

    fn begin() -> wire::Begin {
        wire::Begin {
            version: wire::VERSION,
            region_count: 2,
            entry: layout::USER_IMAGE_MIN + 3,
            stack_pointer: layout::USER_STACK_TOP - 128,
            initial_thread_pointer: 0,
            frame_budget: 46,
            supervision: wire::SUPERVISION_CAPABILITY | wire::SUPERVISION_RIGHTS,
            foreign_wire_version: 2,
        }
    }

    fn declaration() -> Declaration {
        Declaration::validate(begin(), &[image(), stack()]).unwrap()
    }

    fn low_image() -> wire::Region {
        wire::Region {
            start: 0x20_0000,
            end: 0x20_1000,
            initial_start: 0x20_0000,
            permissions: wire::Permissions::READ_EXECUTE,
            kind: wire::Kind::Image,
            content_address: 0x20_0003,
            content_bytes: 5,
        }
    }

    fn low_stack() -> wire::Region {
        wire::Region {
            start: 0x3000_0000,
            end: 0x3002_0000,
            initial_start: 0x3000_0000,
            permissions: wire::Permissions::READ_WRITE,
            kind: wire::Kind::Stack,
            content_address: 0,
            content_bytes: 0,
        }
    }

    fn low_begin() -> wire::Begin {
        wire::Begin {
            version: wire::VERSION_LOW_BASE,
            entry: 0x20_0003,
            stack_pointer: 0x3002_0000 - 128,
            ..begin()
        }
    }

    #[cfg(all(feature = "low-region", feature = "frame-admission-v0"))]
    #[test]
    fn accounted_reservation_charges_shared_tables_and_unbacked_regions_exactly() {
        let heap = wire::Region {
            start: 0x20_1000,
            end: 0x20_3000,
            initial_start: 0x20_3000,
            permissions: wire::Permissions::READ_WRITE,
            kind: wire::Kind::Heap,
            content_address: 0,
            content_bytes: 0,
        };
        let begin = wire::Begin {
            region_count: 3,
            frame_budget: u64::MAX,
            ..low_begin()
        };
        let image = Declaration::validate(begin, &[low_image(), heap, low_stack()]).unwrap();
        let mut frames = crate::memory::FrameAllocator::new();
        frames.add_usable(4096, 65 * 4096);
        let expected = 35 + 2 + 3 + layout::KERNEL_STACK_PAGES;
        image
            .accounted_reservation()
            .unwrap()
            .admit(&mut frames, 9)
            .unwrap();
        assert_eq!(frames.reservation(9), Some((expected, 0)));
        assert_eq!(frames.idle_reserved_frames(), expected);
        frames.retire_reservation(9).unwrap();
        assert_eq!(frames.idle_reserved_frames(), 0);
        assert_eq!(declaration().accounted_reservation(), Err(Error::Invalid));
    }

    #[test]
    fn a_kernel_without_low_base_roots_does_not_know_version_two() {
        assert!(Declaration::version_known(wire::VERSION));
        assert!(!Declaration::version_known(0));
        assert!(!Declaration::version_known(3));
        assert_eq!(
            Declaration::version_known(wire::VERSION_LOW_BASE),
            cfg!(feature = "low-region")
        );
        // The decoder accepts the word in every build; the build decides.
        let mut raw = low_begin().to_bytes();
        assert!(wire::Begin::from_bytes(&raw).is_some());
        raw[..8].copy_from_slice(&3_u64.to_le_bytes());
        assert!(wire::Begin::from_bytes(&raw).is_none());
        #[cfg(not(feature = "low-region"))]
        {
            assert!(!Declaration::version_known(wire::VERSION_LOW_BASE));
            // And validation refuses it too, supervised or not.
            assert!(Declaration::validate(low_begin(), &[low_image(), low_stack()]).is_err());
        }
    }

    #[test]
    fn low_addresses_need_the_explicit_supervised_low_base_version() {
        // Version 1 never accepts a low region, in any build.
        let v1_low = wire::Begin {
            version: wire::VERSION,
            ..low_begin()
        };
        assert!(Declaration::validate(v1_low, &[low_image(), low_stack()]).is_err());
        // The native constructor refuses low addresses outright.
        assert!(
            regions::Region::new(
                0x20_0000,
                0x20_1000,
                0x20_0000,
                regions::Permissions::READ_EXECUTE,
                regions::Kind::Image
            )
            .is_err()
        );
        let accepted = Declaration::validate(low_begin(), &[low_image(), low_stack()]);
        if !cfg!(feature = "low-region") {
            assert!(accepted.is_err());
            return;
        }
        assert!(accepted.unwrap().plan().low());
        // Unsupervised low-base images are not admitted.
        let unsupervised = wire::Begin {
            supervision: 0,
            foreign_wire_version: 0,
            ..low_begin()
        };
        assert!(Declaration::validate(unsupervised, &[low_image(), low_stack()]).is_err());
        // One address space has one region: no mixing in either version.
        assert!(Declaration::validate(low_begin(), &[low_image(), stack()]).is_err());
        assert!(Declaration::validate(begin(), &[image(), low_stack()]).is_err());
        // The first 64 KiB, the end of the region and the alias are refused.
        for (start, end) in [
            (0, 0x1000),
            (0xf000, 0x1_1000),
            (
                layout::LOW_REGION_END - 0x1000,
                layout::LOW_REGION_END + 0x1000,
            ),
            (
                layout::KERNEL_ALIAS_BASE + 0x20_0000,
                layout::KERNEL_ALIAS_BASE + 0x20_1000,
            ),
        ] {
            let image = wire::Region {
                start,
                end,
                initial_start: start,
                content_address: 0,
                content_bytes: 0,
                ..low_image()
            };
            let begin = wire::Begin {
                entry: start,
                ..low_begin()
            };
            assert!(Declaration::validate(begin, &[image, low_stack()]).is_err());
        }
        // The thread pointer must lie in the image's own region.
        let high_tp = wire::Begin {
            initial_thread_pointer: layout::USER_IMAGE_MIN,
            ..low_begin()
        };
        assert!(Declaration::validate(high_tp, &[low_image(), low_stack()]).is_err());
        let low_tp = wire::Begin {
            initial_thread_pointer: 0x3000_1000,
            ..low_begin()
        };
        assert!(Declaration::validate(low_tp, &[low_image(), low_stack()]).is_ok());
    }

    #[test]
    fn fresh_and_declared_tasks_have_no_grow_down_stack_authority() {
        const { assert!(!crate::process::Task::EMPTY.stack_growable) };
    }

    #[test]
    fn exact_charge_entry_stack_and_supervision_are_validated() {
        let declaration = declaration();
        assert_eq!(declaration.plan().regions().len(), 2);
        assert_eq!(
            declaration
                .plan()
                .charge(regions::ChargeScope::Declared)
                .unwrap()
                .total(),
            Some(46)
        );
        assert!(
            Declaration::validate(
                wire::Begin {
                    frame_budget: 45,
                    ..begin()
                },
                &[image(), stack()]
            )
            .is_err()
        );
        assert!(
            Declaration::validate(
                wire::Begin {
                    entry: layout::USER_STACK_BASE,
                    ..begin()
                },
                &[image(), stack()]
            )
            .is_err()
        );
        assert!(
            Declaration::validate(
                wire::Begin {
                    stack_pointer: layout::USER_STACK_TOP - 127,
                    ..begin()
                },
                &[image(), stack()]
            )
            .is_err()
        );
        assert!(
            Declaration::validate(
                wire::Begin {
                    initial_thread_pointer: u64::MAX,
                    ..begin()
                },
                &[image(), stack()]
            )
            .is_err()
        );
    }

    fn budgeted(budget: u64) -> Declaration {
        Declaration::validate(
            wire::Begin {
                frame_budget: budget,
                ..begin()
            },
            &[image(), stack()],
        )
        .unwrap()
    }

    #[test]
    fn only_an_admission_authority_turns_the_budget_into_a_reservation() {
        let budget = crate::syscall::MAX_FRAME_ADMISSION_FRAMES;
        assert_eq!(
            budgeted(budget).reservation(true).unwrap().frames(),
            Some(budget as usize)
        );
    }

    #[cfg(feature = "frame-admission-core")]
    #[test]
    fn an_unauthorized_begin_is_refused_where_children_are_reserved() {
        use crate::memory::{FrameAllocator, FrameOwner};
        let budget = 4096;
        let declaration = budgeted(budget);
        // Refused outright: no reservation value exists to construct with,
        // so no unreserved child and no frames withheld on the caller's word.
        assert_eq!(declaration.reservation(false), Err(super::Unauthorized));
        let mut frames = FrameAllocator::new();
        frames.add_usable(4096, 4096 + 8192 * 4096);
        assert_eq!(frames.idle_reserved_frames(), 0);
        assert!(frames.can_allocate_pages(FrameOwner::UserPage(9), 8192));
        // The authorized caller's reservation is real and is what it asked for.
        let reservation = declaration.reservation(true).unwrap();
        reservation.admit(&mut frames, 7).unwrap();
        assert_eq!(frames.reservation(7), Some((budget as usize, 0)));
        assert_eq!(frames.idle_reserved_frames(), budget as usize);
        assert!(!frames.can_allocate_pages(FrameOwner::UserPage(9), 8192));
    }

    #[cfg(not(feature = "frame-admission-core"))]
    #[test]
    fn a_build_without_reservations_keeps_the_budget_as_a_bound_only() {
        assert_eq!(budgeted(4096).reservation(false).unwrap().frames(), None);
    }

    #[test]
    fn unsupervised_and_supervised_wire_versions_cannot_be_ambiguous() {
        let ordinary = wire::Begin {
            supervision: 0,
            foreign_wire_version: 0,
            ..begin()
        };
        assert!(Declaration::validate(ordinary, &[image(), stack()]).is_ok());
        let supervised = wire::Begin {
            supervision: wire::SUPERVISION_CAPABILITY | wire::SUPERVISION_RIGHTS,
            foreign_wire_version: 2,
            ..begin()
        };
        assert!(Declaration::validate(supervised, &[image(), stack()]).is_ok());
        for (supervision, version) in [
            (0, 2),
            (wire::SUPERVISION_CAPABILITY | wire::SUPERVISION_RIGHTS, 1),
            (wire::SUPERVISION_CAPABILITY | wire::RIGHT_SUPERVISE_TP, 2),
            (
                wire::SUPERVISION_CAPABILITY | wire::SUPERVISION_RIGHTS | 2,
                2,
            ),
        ]
        .into_iter()
        // A supervision word names supervision rights only: the handle
        // rights below bit 4, the rights allocated above bit 7 (GRANT,
        // EXECUTE_MEMORY) and every undefined bit up to 63 are refused.
        .chain((1..4).chain(8..64).map(|bit| {
            (
                wire::SUPERVISION_CAPABILITY | wire::SUPERVISION_RIGHTS | 1 << bit,
                2,
            )
        })) {
            assert!(
                Declaration::validate(
                    wire::Begin {
                        supervision,
                        foreign_wire_version: version,
                        ..begin()
                    },
                    &[image(), stack()]
                )
                .is_err()
            );
        }
    }

    #[test]
    fn heap_and_anonymous_reservations_charge_their_complete_extent() {
        let heap = wire::Region {
            start: layout::USER_IMAGE_MIN + 0x103000,
            end: layout::USER_IMAGE_MIN + 0x105000,
            initial_start: layout::USER_IMAGE_MIN + 0x105000,
            permissions: wire::Permissions::READ_WRITE,
            kind: wire::Kind::Heap,
            content_address: 0,
            content_bytes: 0,
        };
        let anonymous = wire::Region {
            start: layout::USER_IMAGE_MIN + 0x600000,
            end: layout::USER_IMAGE_MIN + 0x610000,
            initial_start: layout::USER_IMAGE_MIN + 0x610000,
            permissions: wire::Permissions::READ_WRITE,
            kind: wire::Kind::Anonymous,
            content_address: 0,
            content_bytes: 0,
        };
        let declaration = Declaration::validate(
            wire::Begin {
                region_count: 4,
                frame_budget: 65,
                ..begin()
            },
            &[image(), stack(), heap, anonymous],
        )
        .unwrap();
        assert_eq!(
            declaration
                .plan()
                .charge(regions::ChargeScope::Initial)
                .unwrap()
                .data_pages,
            33
        );
        assert_eq!(
            declaration
                .plan()
                .charge(regions::ChargeScope::Declared)
                .unwrap()
                .data_pages,
            51
        );
    }

    #[test]
    fn content_must_be_nonempty_addressed_and_entirely_initially_backed() {
        for (address, bytes) in [
            (layout::USER_IMAGE_MIN, 0),
            (0, 1),
            (layout::USER_IMAGE_MIN + 4095, 2),
            (layout::USER_IMAGE_MIN + 4096, 1),
            (layout::USER_IMAGE_MIN, u64::MAX),
        ] {
            let mut descriptor = image();
            descriptor.content_address = address;
            descriptor.content_bytes = bytes;
            assert!(Declaration::validate(begin(), &[descriptor, stack()]).is_err());
        }
    }

    #[test]
    fn sixteen_descriptors_fit_and_seventeen_are_refused() {
        let mut descriptors = [wire::Region::EMPTY; 17];
        descriptors[0] = image();
        descriptors[1] = stack();
        for (index, descriptor) in descriptors.iter_mut().enumerate().skip(2) {
            let start = layout::USER_IMAGE_MIN + 0x200000 + index as u64 * 8192;
            *descriptor = wire::Region {
                start,
                end: start + 4096,
                initial_start: start + 4096,
                permissions: wire::Permissions::NONE,
                kind: wire::Kind::Guard,
                content_address: 0,
                content_bytes: 0,
            };
        }
        assert!(
            Declaration::validate(
                wire::Begin {
                    region_count: 16,
                    frame_budget: 100,
                    ..begin()
                },
                &descriptors[..16]
            )
            .is_ok()
        );
        assert!(
            Declaration::validate(
                wire::Begin {
                    region_count: 17,
                    frame_budget: 100,
                    ..begin()
                },
                &descriptors
            )
            .is_err()
        );
    }

    #[test]
    fn loads_are_sequential_per_region_and_copy_failure_does_not_advance() {
        let mut declaration = declaration();
        let request = wire::Load {
            region_index: 0,
            content_offset: 0,
            source_address: 0x8000500000,
            bytes: 2,
        };
        assert!(
            declaration
                .load(
                    wire::Load {
                        content_offset: 1,
                        ..request
                    },
                    |_, _| Ok(())
                )
                .is_err()
        );
        assert!(!declaration.is_complete());
        assert!(
            declaration
                .load(request, |_, _| Err(Error::Invalid))
                .is_err()
        );
        assert!(!declaration.is_complete());
        declaration
            .load(request, |region, source| {
                assert_eq!(region.content_address, layout::USER_IMAGE_MIN + 3);
                assert_eq!(source, 0x8000500000);
                Ok(())
            })
            .unwrap();
        declaration
            .load(
                wire::Load {
                    content_offset: 2,
                    bytes: 3,
                    ..request
                },
                |_, _| Ok(()),
            )
            .unwrap();
        assert!(declaration.is_complete());
        assert!(
            declaration
                .load(
                    wire::Load {
                        content_offset: 5,
                        bytes: 1,
                        ..request
                    },
                    |_, _| Ok(())
                )
                .is_err()
        );
    }
}
