//! Shared loader geometry for construction validation and exact linked-image budgets.
use crate::{elf, layout};
/// Geometry ceiling, not a physical-memory promise or a per-process slot array.
/// Leaves are allocated through the hierarchy and charged as real owned frames.
pub const MAX_LEAF_TABLES: usize = layout::USER_LEAVES;

/// Fixed served-init promise for all legal service windows. Demand-only
/// ordinary heap expansion does not turn the whole envelope into a promise.
pub const SERVED_INIT_FRAMES: usize = crate::regions::native_service_frame_bound();
#[cfg(not(feature = "builder-profile"))]
const _: () = assert!(SERVED_INIT_FRAMES == 24635);

/// Exact initial loader charge: mapped image pages, initial stack, distinct
/// 2-MiB leaves, three upper tables, and the contiguous kernel stack.
/// Reject overlapping rounded segments just as the actual mapper does.
pub fn construction_frames(image: &elf::Image) -> Option<usize> {
    charge(image, false)
}
/// End of the heap search for `map`: a process holding a frame reservation
/// stays inside the heap its budget charged; others use the whole window.
pub fn heap_search_end(reserved: bool) -> u64 {
    if reserved {
        layout::SERVICE_HEAP_END
    } else {
        layout::USER_HEAP_END
    }
}

/// Conservative budget for a catalog service, recalculated for the exact
/// linked image. Includes every image and grow-down stack page and the
/// service heap prefix (32 MiB ordinary, 384 MiB builder).
pub fn service_frames(image: &elf::Image) -> Option<usize> {
    charge(image, true)
}
fn charge(image: &elf::Image, full_windows: bool) -> Option<usize> {
    use crate::regions::{ChargeScope, RegionPlan};
    let heap_end = if full_windows {
        layout::SERVICE_HEAP_END
    } else {
        layout::USER_HEAP_END
    };
    let plan = RegionPlan::native(image, heap_end).ok()?;
    let scope = if full_windows {
        ChargeScope::Declared
    } else {
        ChargeScope::Initial
    };
    let charge = plan.charge(scope).ok()?;
    if charge.leaf_tables > MAX_LEAF_TABLES {
        return None;
    }
    charge.total()
}

/// The declared minimum served operating environment (docs/FRAME-ADMISSION-
/// V0-INTERFACE.md: 256 MiB guest RAM, the default geometry). A headroom
/// budget is admissible only from measurements taken there.
pub const DECLARED_MINIMUM_RAM_MIB: u64 = 256;

/// E24 development profile: served init's measured frame ownership and the
/// headroom derived from it (budgets/served-init-headroom.toml). All counts
/// are frames charged to init's reservation, from the kernel census.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitHeadroomRecord {
    /// Guest RAM of the measured boot.
    pub ram_mib: u64,
    /// Init's ownership when it admitted itself.
    pub admitted_used: u64,
    /// Peak ownership from admission until the services were ready.
    pub startup_peak: u64,
    /// Peak ownership from readiness until the shutdown request.
    pub steady_peak: u64,
    /// Peak ownership over init's whole life, shutdown included.
    pub life_peak: u64,
    /// Frames added above the measured growth.
    pub margin: u64,
    /// The headroom the record declares; must equal its derivation.
    pub headroom: u64,
}

/// Recomputes the record's headroom (measured growth plus margin) and refuses
/// any record that cannot support the declared minimum environment.
pub fn derive_init_headroom(record: &InitHeadroomRecord) -> Result<u64, &'static str> {
    if cfg!(feature = "builder-profile") {
        return Err("the headroom record is measured for the default geometry only");
    }
    if record.ram_mib != DECLARED_MINIMUM_RAM_MIB {
        return Err("measured outside the declared minimum operating environment");
    }
    if record.startup_peak < record.admitted_used
        || record.steady_peak < record.admitted_used
        || record.life_peak < record.startup_peak.max(record.steady_peak)
    {
        return Err("inconsistent measurement");
    }
    let growth = record.life_peak - record.admitted_used;
    if record.margin == 0 {
        return Err("a zero margin leaves no allowance for unmeasured paths");
    }
    let derived = growth
        .checked_add(record.margin)
        .ok_or("headroom overflows")?;
    if derived != record.headroom {
        return Err("record headroom is not its derivation");
    }
    if record.admitted_used + derived > SERVED_INIT_FRAMES as u64 {
        return Err("headroom exceeds the fixed served-init commitment");
    }
    Ok(derived)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(not(feature = "builder-profile"))]
    fn headroom_records_that_cannot_support_the_minimum_are_refused() {
        let good = InitHeadroomRecord {
            ram_mib: 256,
            admitted_used: 58,
            startup_peak: 61,
            steady_peak: 62,
            life_peak: 63,
            margin: 10,
            headroom: 15,
        };
        assert_eq!(derive_init_headroom(&good), Ok(15));
        let refused = |change: fn(&mut InitHeadroomRecord), why: &str| {
            let mut record = good;
            change(&mut record);
            assert_eq!(derive_init_headroom(&record), Err(why), "{record:?}");
        };
        let env = "measured outside the declared minimum operating environment";
        refused(|r| r.ram_mib = 512, env);
        refused(|r| r.ram_mib = 128, env);
        refused(|r| r.headroom = 14, "record headroom is not its derivation");
        refused(|r| r.headroom = 16, "record headroom is not its derivation");
        refused(|r| r.life_peak = 61, "inconsistent measurement");
        refused(|r| r.startup_peak = 57, "inconsistent measurement");
        refused(
            |r| r.margin = 0,
            "a zero margin leaves no allowance for unmeasured paths",
        );
        let bound = "headroom exceeds the fixed served-init commitment";
        refused(
            |r| {
                r.margin = SERVED_INIT_FRAMES as u64 - 63 + 1;
                r.headroom = SERVED_INIT_FRAMES as u64 - 58 + 1;
            },
            bound,
        );
        let mut at_bound = good;
        at_bound.margin = SERVED_INIT_FRAMES as u64 - 63;
        at_bound.headroom = SERVED_INIT_FRAMES as u64 - 58;
        assert_eq!(
            derive_init_headroom(&at_bound),
            Ok(SERVED_INIT_FRAMES as u64 - 58)
        );
    }
    #[test]
    fn kernel_stack_is_charged_at_its_allocated_size() {
        let mut image = elf::Image {
            entry: layout::USER_IMAGE_MIN,
            segments: [elf::LoadSegment::EMPTY; elf::MAX_LOAD_SEGMENTS],
            segment_count: 1,
        };
        image.segments[0].virtual_address = layout::USER_IMAGE_MIN;
        image.segments[0].memory_size = 4096;
        // One image, two initial user-stack pages, two leaves, three upper
        // tables, and the kernel stack: 8 pages, or 16 in the builder profile.
        let stack = if cfg!(feature = "builder-profile") {
            16
        } else {
            8
        };
        assert_eq!(layout::KERNEL_STACK_PAGES, stack);
        assert_eq!(construction_frames(&image), Some(8 + stack));
    }
    #[test]
    #[cfg(not(feature = "builder-profile"))]
    fn retained_service_image_budgets_and_changed_leaf_geometry() {
        for (image_pages, expected) in [(87, 9333), (188, 9434), (189, 9435)] {
            let mut image = elf::Image {
                entry: layout::USER_IMAGE_MIN,
                segments: [elf::LoadSegment::EMPTY; elf::MAX_LOAD_SEGMENTS],
                segment_count: 1,
            };
            image.segments[0].virtual_address = layout::USER_IMAGE_MIN;
            image.segments[0].memory_size = image_pages * 4096;
            assert_eq!(service_frames(&image), Some(expected));
            assert_eq!(construction_frames(&image), Some(image_pages + 15));
            image.segments[0].virtual_address += (2 << 20) - 4096;
            assert_eq!(service_frames(&image), Some(expected + 1));
        }
        assert_eq!(MAX_LEAF_TABLES, layout::USER_LEAVES);
        assert_eq!(SERVED_INIT_FRAMES, 24635);
    }
    #[test]
    #[cfg(all(
        feature = "builder-profile",
        not(feature = "builder-large-envelope"),
        not(feature = "builder-class-heap")
    ))]
    fn builder_profile_service_budgets() {
        // The 384 MiB heap adds 90,112 data pages and 176 leaf tables to the
        // accepted vectors (9333, 9434, 9435); the 16-page kernel stack adds
        // eight more frames.
        for (image_pages, expected) in [(87, 99629), (188, 99730), (189, 99731)] {
            let mut image = elf::Image {
                entry: layout::USER_IMAGE_MIN,
                segments: [elf::LoadSegment::EMPTY; elf::MAX_LOAD_SEGMENTS],
                segment_count: 1,
            };
            image.segments[0].virtual_address = layout::USER_IMAGE_MIN;
            image.segments[0].memory_size = image_pages * 4096;
            assert_eq!(service_frames(&image), Some(expected));
            assert!(expected as u64 <= crate::syscall::MAX_FRAME_ADMISSION_FRAMES);
            assert_eq!(construction_frames(&image), Some(image_pages + 23));
            image.segments[0].virtual_address += (2 << 20) - 4096;
            assert_eq!(service_frames(&image), Some(expected + 1));
        }
        assert_eq!(MAX_LEAF_TABLES, 512);
        assert_eq!(SERVED_INIT_FRAMES, 224 * 512 + 224 + 3 + 16);
        assert!(SERVED_INIT_FRAMES as u64 <= crate::syscall::MAX_FRAME_ADMISSION_FRAMES);
    }
    #[test]
    #[cfg(feature = "builder-large-envelope")]
    fn builder_large_envelope_budgets() {
        // The service budget backs only the 384 MiB heap prefix: the same
        // pages and leaves as the 384 MiB profile (99629, 99730, 99731),
        // plus one page directory, because the heap now starts in GiB 1.
        assert_eq!(MAX_LEAF_TABLES, 1536);
        assert_eq!(layout::USER_LEAVES, 1536);
        for (image_pages, expected) in [(87usize, 99630), (188, 99731), (189, 99732)] {
            let mut image = elf::Image {
                entry: layout::USER_IMAGE_MIN,
                segments: [elf::LoadSegment::EMPTY; elf::MAX_LOAD_SEGMENTS],
                segment_count: 1,
            };
            image.segments[0].virtual_address = layout::USER_IMAGE_MIN;
            image.segments[0].memory_size = image_pages * 4096;
            assert_eq!(service_frames(&image), Some(expected));
            assert!(expected as u64 <= crate::syscall::MAX_FRAME_ADMISSION_FRAMES);
            // Construction never charges the heap window, so it is unchanged.
            assert_eq!(construction_frames(&image), Some(image_pages + 23));
        }
    }
    #[test]
    #[cfg(feature = "builder-class-heap")]
    fn builder_class_heap_budgets() {
        // Services keep the 384 MiB profile's budgets (99629, 99730, 99731):
        // only the builder class's 512 MiB window raises the leaf bound.
        assert_eq!(layout::USER_HEAP_PAGES, 98304);
        assert_eq!(layout::BUILDER_CLASS_HEAP_PAGES, 131072);
        assert_eq!(MAX_LEAF_TABLES, 512);
        assert_eq!(heap_search_end(false), layout::USER_HEAP_END);
        assert_eq!(heap_search_end(true), layout::USER_HEAP_END);
        for (image_pages, expected) in [(87, 99629), (188, 99730), (189, 99731)] {
            let mut image = elf::Image {
                entry: layout::USER_IMAGE_MIN,
                segments: [elf::LoadSegment::EMPTY; elf::MAX_LOAD_SEGMENTS],
                segment_count: 1,
            };
            image.segments[0].virtual_address = layout::USER_IMAGE_MIN;
            image.segments[0].memory_size = image_pages * 4096;
            assert_eq!(service_frames(&image), Some(expected));
            assert_eq!(construction_frames(&image), Some(image_pages + 23));
        }
        // The builder budgets fit the unchanged ceiling.
        assert!(
            crate::builder_class::COMPILER_FRAMES as u64
                <= crate::syscall::MAX_FRAME_ADMISSION_FRAMES
        );
    }
}

#[cfg(all(test, not(feature = "builder-profile")))]
mod regions255_regressions {
    use super::*;

    #[test]
    fn original_dos2_candidate05_geometry_has_an_honest_ordinary_charge() {
        // PT_LOAD geometry of the unchanged candidate05 ELF, SHA256
        // 6e9cc7668256f64a92e9b6a58f5ca7f95d6292686c7f185b51e35f062e3fdf58.
        // This is metadata, not a smaller DOSBox workload or private game data.
        let mut image = elf::Image {
            entry: 549_761_568_084,
            segments: [elf::LoadSegment::EMPTY; elf::MAX_LOAD_SEGMENTS],
            segment_count: 2,
        };
        image.segments[0] = elf::LoadSegment {
            offset: 4096,
            virtual_address: 549_760_008_192,
            file_size: 2_223_548,
            memory_size: 2_223_548,
            flags: elf::PF_READ | elf::PF_EXECUTE,
            alignment: 4096,
        };
        image.segments[1] = elf::LoadSegment {
            offset: 2_228_224,
            virtual_address: 549_762_232_320,
            file_size: 172_224,
            memory_size: 48_613_376,
            flags: elf::PF_READ | elf::PF_WRITE,
            alignment: 4096,
        };
        // 21,628 committed image/stack/service-heap pages, 43 distinct leaves,
        // three upper tables and eight kernel-stack pages. No hidden tables.
        assert_eq!(service_frames(&image), Some(21_682));
    }

    #[test]
    fn disjoint_permissions_in_one_leaf_charge_the_union_once() {
        let mut image = elf::Image {
            entry: layout::USER_IMAGE_MIN,
            segments: [elf::LoadSegment::EMPTY; elf::MAX_LOAD_SEGMENTS],
            segment_count: 2,
        };
        for (index, flags) in [elf::PF_READ | elf::PF_EXECUTE, elf::PF_READ | elf::PF_WRITE]
            .into_iter()
            .enumerate()
        {
            image.segments[index].virtual_address = layout::USER_IMAGE_MIN + index as u64 * 8192;
            image.segments[index].memory_size = 4096;
            image.segments[index].flags = flags;
        }
        assert_eq!(construction_frames(&image), Some(17));
        assert_eq!(service_frames(&image), Some(9248));
    }

    #[test]
    fn construction_refuses_writable_executable_image_regions() {
        let mut image = elf::Image {
            entry: layout::USER_IMAGE_MIN,
            segments: [elf::LoadSegment::EMPTY; elf::MAX_LOAD_SEGMENTS],
            segment_count: 1,
        };
        image.segments[0].virtual_address = layout::USER_IMAGE_MIN;
        image.segments[0].memory_size = 4096;
        image.segments[0].flags = elf::PF_READ | elf::PF_WRITE | elf::PF_EXECUTE;
        assert_eq!(construction_frames(&image), None);
    }
}
