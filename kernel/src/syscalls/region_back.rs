//! Supervised BACK and RELEASE as one transaction over a child's declared
//! plan and its address space. It is kept apart from the syscall adapter so
//! the exact production transaction also runs on the host
//! (`examples/l2_region_back.rs`), where its cost and its rollback are measured.
use crate::vm;
use absd_kernel::memory::{FrameAllocator, FrameOwner};
use absd_kernel::process::AddressSpace;
use absd_kernel::regions::RegionPlan;

const PAGE: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Invalid,
    NoMemory,
}

/// Backs `pages` pages of region `index` at `address`, or, for a zero
/// address, at the lowest placement the plan accepts, and returns the start.
///
/// Placement is decided from the plan's backing history alone, in a number of
/// steps bounded by the extent table and not by the region's size. Mapping
/// work is proportional to the admitted range. A refusal leaves
/// the plan, the mappings and the frame counts as they were.
///
/// `fail_at` is the rollback fixture's injection: the map of that page index
/// fails as an allocation would. Production passes `None`.
///
/// # Safety
/// `space` is the address space `plan` describes, owned by `owner`, and the
/// caller holds allocator and address-space serialization. `invalidate`
/// completes the translation fence for each page a rollback unmaps.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn back(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    plan: &mut RegionPlan,
    owner: u32,
    index: usize,
    address: u64,
    pages: u64,
    fail_at: Option<u64>,
    mut invalidate: impl FnMut(u64),
) -> Result<u64, Error> {
    let bytes = pages.checked_mul(PAGE).ok_or(Error::Invalid)?;
    let mut pending = *plan;
    let placed = address == 0;
    let address = if placed {
        pending.place(index, pages).ok_or(Error::NoMemory)?
    } else {
        address
    };
    let end = address.checked_add(bytes).ok_or(Error::Invalid)?;
    let refused = if placed {
        Error::NoMemory
    } else {
        Error::Invalid
    };
    pending.back(index, address, end).map_err(|_| refused)?;
    // A range request cannot start a large walk with fewer data frames than
    // pages. The later full preflight adds any required table frames.
    if pages > absd_abi::declared_image::MAX_MUTATION_PAGES
        && !frames.can_allocate_pages(FrameOwner::UserPage(owner), pages as usize)
    {
        return Err(Error::NoMemory);
    }
    // Every page ever mapped in a Heap or Anonymous region is in its backing
    // history, so a run the plan accepts is unmapped; this walk confirms it
    // and prices the page tables the run still needs.
    let needed = unsafe { vm::mapping_frames(space, address, pages) }.map_err(|_| refused)?;
    if !frames.can_allocate_pages(FrameOwner::UserPage(owner), needed) {
        return Err(Error::NoMemory);
    }
    let before = unsafe { vm::table_snapshot(space, address, pages) }.ok_or(refused)?;
    for mapped in 0..pages {
        let result = if fail_at == Some(mapped) {
            Err(vm::MapError::NoMemory)
        } else {
            unsafe { vm::map_user_page(frames, space, owner, address + mapped * PAGE, true, false) }
                .map(|_| ())
        };
        let Err(error) = result else {
            continue;
        };
        for undo in 0..mapped {
            let result = unsafe {
                vm::unmap_user_page_fenced(
                    frames,
                    space,
                    owner,
                    address + undo * PAGE,
                    |_, page| invalidate(page),
                )
            };
            assert!(result.is_ok(), "supervised back rollback failed");
        }
        // Leaf tables and directories the failed run created go back too.
        unsafe { vm::rollback_empty_tables(frames, space, &before, owner) };
        return Err(match error {
            vm::MapError::NoMemory => Error::NoMemory,
            _ => Error::Invalid,
        });
    }
    *plan = pending;
    Ok(address)
}

/// Unmaps `pages` mapped pages of region `index` starting at `address`.
/// Nothing is unmapped unless every page is mapped; the backing history keeps
/// the extent, so a released range is not backed again.
///
/// # Safety
/// As for [`back`].
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn release(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    plan: &RegionPlan,
    owner: u32,
    index: usize,
    address: u64,
    pages: u64,
    mut invalidate: impl FnMut(u64),
) -> Result<(), Error> {
    let region = *plan.regions().get(index).ok_or(Error::Invalid)?;
    let end = pages
        .checked_mul(PAGE)
        .and_then(|bytes| address.checked_add(bytes))
        .ok_or(Error::Invalid)?;
    if address == 0
        || !address.is_multiple_of(PAGE)
        || address < region.start()
        || end > region.end()
    {
        return Err(Error::Invalid);
    }
    for page in (address..end).step_by(PAGE as usize) {
        if !unsafe { vm::owns_private_page(frames, space, owner, page) } {
            return Err(Error::Invalid);
        }
    }
    for page in (address..end).step_by(PAGE as usize) {
        let result = unsafe {
            vm::unmap_user_page_fenced(frames, space, owner, page, |_, address| invalidate(address))
        };
        assert!(result.is_ok(), "validated supervised release failed");
    }
    Ok(())
}
