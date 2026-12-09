//! Read actual type sizes with/without the diagnostic; no execution claim.
use std::mem::size_of;

fn main() {
    #[cfg(feature = "regions-measurement")]
    let (observer, snapshot) = (
        size_of::<absd_kernel::region_observer::Observer>(),
        size_of::<absd_kernel::region_observer::Snapshot>(),
    );
    #[cfg(not(feature = "regions-measurement"))]
    let (observer, snapshot) = (0, 0);
    println!(
        "{{\"diagnostic\":{},\"allocator\":{},\"process\":{},\"process_table\":{},\"observer\":{observer},\"snapshot\":{snapshot},\"coherent_scratch_bytes\":{}}}",
        cfg!(feature = "regions-measurement"),
        size_of::<absd_kernel::memory::FrameAllocator>(),
        size_of::<absd_kernel::process::Process>(),
        size_of::<absd_kernel::process::ProcessTable>(),
        (absd_kernel::frame_geometry::MAX_LEAF_TABLES + absd_kernel::layout::USER_DIRECTORIES + 2)
            * size_of::<u64>(),
    );
}
