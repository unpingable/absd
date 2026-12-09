//! Bootstrap-only admission policy. All transitions run under kernel serialization.

/// Called before constructing init: every byte not currently allocatable is
/// measured boot overhead (including untracked and partial-page usable RAM).
/// No user allocation has yet consumed any of the three commitments.
pub fn boot_minimum_bytes(usable: u64, free_frames: u64, total_frames: u64) -> Option<u64> {
    let overhead = usable.checked_sub(free_frames.checked_mul(4096)?)?;
    overhead.checked_add(total_frames.checked_mul(4096)?)
}

/// The boot minimum against frames still uncommitted: free frames less every
/// idle reservation already held before init (E22's settlement account, for
/// one). A reservation's used frames are already off the free count and its
/// idle frames come off here, so each frame is counted once.
#[cfg(feature = "frame-admission-core")]
pub fn served_boot_minimum(
    frames: &crate::memory::FrameAllocator,
    usable: u64,
    total_frames: u64,
) -> Option<u64> {
    let uncommitted = frames
        .free_frames()
        .checked_sub(frames.idle_reserved_frames())?;
    boot_minimum_bytes(usable, uncommitted as u64, total_frames)
}

#[cfg(test)]
mod boot_tests {
    use super::*;
    #[test]
    #[cfg(feature = "frame-admission-core")]
    fn reservations_held_before_init_count_once_as_reserved() {
        use crate::memory::{FrameAllocator, FrameOwner};
        let usable = 64 * 4096;
        let mut f = FrameAllocator::new();
        f.add_usable(4096, 65 * 4096);
        let free = f.free_frames() as u64;
        let bare = boot_minimum_bytes(usable, free, 10).unwrap();
        assert_eq!(served_boot_minimum(&f, usable, 10), Some(bare));
        // A 4-frame account (E22's settlement shape) with nothing used yet:
        // all four are reserved, so the minimum rises by four frames.
        f.admit(5, 4).unwrap();
        assert_eq!(served_boot_minimum(&f, usable, 10), Some(bare + 4 * 4096));
        // Using the account moves frames from idle to allocated: still four.
        f.allocate(FrameOwner::UserPage(5)).unwrap();
        f.allocate(FrameOwner::UserPage(5)).unwrap();
        assert_eq!(served_boot_minimum(&f, usable, 10), Some(bare + 4 * 4096));
        // An unreserved allocation is plain overhead: one more frame.
        f.allocate(FrameOwner::Kernel).unwrap();
        assert_eq!(served_boot_minimum(&f, usable, 10), Some(bare + 5 * 4096));
    }
    #[test]
    fn backing_not_nominal_ram_controls_admission() {
        let total = 35194;
        for nominal in [128, 256, 512] {
            let usable = nominal * 1024 * 1024 - 131072;
            let free = (usable - 8 * 1024 * 1024) / 4096;
            let minimum = boot_minimum_bytes(usable, free, total).unwrap();
            assert_eq!(usable >= minimum, nominal >= 256);
        }
        let usable = 256 * 1024 * 1024 - 131072;
        assert_eq!(boot_minimum_bytes(usable, total, total), Some(usable));
        assert!(boot_minimum_bytes(usable, total - 1, total).unwrap() > usable);
        assert!(boot_minimum_bytes(usable, total + 1, total).unwrap() < usable);
        assert_eq!(boot_minimum_bytes(0, 1, total), None);
        assert_eq!(boot_minimum_bytes(0, 0, u64::MAX), None);
    }
}
use crate::{object::PipeId, program::ServedReadyProbe};

pub const MIN_SERVED_RAM_BYTES: u64 = 268435456;

pub struct BootstrapAdmission {
    init: Option<u64>,
    stream: Option<PipeId>,
    bound: bool,
    closed: bool,
    probe: ServedReadyProbe,
}
impl Default for BootstrapAdmission {
    fn default() -> Self {
        Self::new()
    }
}
impl BootstrapAdmission {
    pub const fn new() -> Self {
        Self {
            init: None,
            stream: None,
            bound: false,
            closed: false,
            probe: ServedReadyProbe::new(),
        }
    }
    pub fn designate(&mut self, pid: u64) {
        assert!(self.init.is_none() && !self.closed);
        self.init = Some(pid);
    }
    pub fn allowed(&self, pid: u64, granted: bool) -> bool {
        cfg!(absd_mutant_frame_authority) || (granted && self.init == Some(pid) && !self.closed)
    }
    /// PipeId includes its incarnation. Keeping it never grants pipe rights or
    /// changes EOF, and a recycled slot cannot match this identity.
    pub fn bind(&mut self, pid: u64, stream: PipeId) {
        if self.init == Some(pid) && !self.bound && !self.closed {
            self.stream = Some(stream);
            self.bound = true;
        }
    }
    pub fn delivered(&mut self, pid: u64, stream: PipeId, bytes: &[u8]) -> bool {
        if self.init == Some(pid)
            && self.stream == Some(stream)
            && !self.closed
            && self.probe.push(bytes)
        {
            self.closed = true;
            self.stream = None;
            return true;
        }
        false
    }
    pub fn retire(&mut self, pid: u64) {
        if self.init == Some(pid) {
            self.closed = true;
            self.stream = None;
        }
    }
}

pub use crate::frame_geometry::construction_frames;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{elf, layout};
    const READY: &[u8] = b"SSH LISTENING port=22 authorized_keys=1 preauth_per_source=2\n";
    #[test]
    fn ready_is_bound_incremental_and_irreversible() {
        let mut gate = BootstrapAdmission::new();
        let pipe = PipeId::for_tests(1);
        gate.designate(42);
        assert!(gate.allowed(42, true));
        assert!(!gate.allowed(1, true));
        assert!(!gate.allowed(42, false));
        gate.bind(42, pipe);
        assert!(!gate.delivered(43, pipe, READY));
        assert!(!gate.delivered(42, PipeId::for_tests(2), READY));
        assert!(!gate.delivered(
            42,
            pipe,
            b"diagnostic SSH LISTENING port=22 authorized_keys=1\n"
        ));
        assert!(!gate.delivered(
            42,
            pipe,
            b"SSH LISTENING port=22 authorized_keys=0 preauth_per_source=2\n"
        ));
        assert!(!gate.delivered(42, pipe, &READY[..11]));
        assert!(gate.delivered(42, pipe, &READY[11..]));
        assert!(!gate.allowed(42, true));
        gate.bind(42, PipeId::for_tests(2));
        assert!(!gate.allowed(42, true));
    }
    #[test]
    fn reused_pipe_and_overflow_cannot_close_or_rebind_generation() {
        let mut pipes = crate::object::PipeTable::boxed_for_test();
        let pipe = pipes
            .create(crate::handle::RIGHT_READ | crate::handle::RIGHT_WRITE)
            .unwrap();
        let mut gate = BootstrapAdmission::new();
        gate.designate(7);
        gate.bind(7, pipe);
        assert!(!gate.delivered(7, pipe, &[b'x'; 97]));
        assert!(!gate.delivered(7, pipe, READY));
        assert!(gate.allowed(7, true));
        pipes.release(pipe, true, true).unwrap();
        let replacement = pipes
            .create(crate::handle::RIGHT_READ | crate::handle::RIGHT_WRITE)
            .unwrap();
        assert_ne!(replacement, pipe);
        gate.bind(7, replacement);
        assert!(!gate.delivered(7, replacement, READY));
        assert!(gate.allowed(7, true));
        gate.retire(7);
        assert!(!gate.allowed(7, true));
    }

    #[test]
    fn teardown_closes_even_without_self_admission_or_ready() {
        let mut gate = BootstrapAdmission::new();
        gate.designate(9);
        gate.retire(9);
        assert!(!gate.allowed(9, true));
    }
    #[test]
    fn construction_charge_counts_distinct_tables_and_rejects_overlap() {
        let mut image = elf::Image {
            entry: layout::USER_IMAGE_MIN,
            segments: [elf::LoadSegment::EMPTY; elf::MAX_LOAD_SEGMENTS],
            segment_count: 1,
        };
        image.segments[0].virtual_address = layout::USER_IMAGE_MIN;
        image.segments[0].memory_size = 4097;
        // 2 image + 2 stack + 2 leaf + 3 upper + the kernel stack (8, or 16 in
        // the builder profile).
        assert_eq!(
            construction_frames(&image),
            Some(9 + layout::KERNEL_STACK_PAGES)
        );
        image.segments[1] = image.segments[0];
        image.segment_count = 2;
        assert_eq!(construction_frames(&image), None);
    }
}

/// The supported dispatch table, shared by both architecture entry paths.
/// Hidden numbers terminate here without invoking either privileged handler.
pub fn dispatch(
    number: u64,
    admit: impl FnOnce() -> i64,
    spawn: impl FnOnce() -> i64,
) -> Option<i64> {
    match number {
        crate::syscall::SYS_FRAME_ADMIT_SELF => Some(admit()),
        crate::syscall::SYS_SPAWN_RESERVED_COPY => Some(spawn()),
        0x7ff0..=0x7ff5 => Some(crate::syscall::ERROR_NOT_IMPLEMENTED),
        _ => None,
    }
}
#[cfg(test)]
mod dispatch_tests {
    use super::*;
    #[test]
    fn supported_dispatch_never_routes_private_calls_even_for_init() {
        for number in 0x7ff0..=0x7ff5 {
            assert_eq!(
                dispatch(
                    number,
                    || panic!("private self"),
                    || panic!("private spawn")
                ),
                Some(-38)
            );
        }
        assert_eq!(dispatch(45, || 123, || panic!("wrong handler")), Some(123));
        assert_eq!(dispatch(46, || panic!("wrong handler"), || 456), Some(456));
        assert_eq!(
            dispatch(44, || panic!("old call"), || panic!("old call")),
            None
        );
    }
}

/// `reserved1` value selecting headroom admission (feature `e24-headroom`):
/// `total` then names frames beyond the caller's complete current ownership,
/// and success returns the resulting total.
#[cfg(feature = "e24-headroom")]
pub const FRAME_ADMIT_HEADROOM: u64 = 1;

/// Authority precedes every argument and caller-memory observation.
pub fn admit_self(
    frames: &mut crate::memory::FrameAllocator,
    pid: u32,
    allowed: bool,
    total: u64,
    reserved1: u64,
    reserved2: u64,
) -> i64 {
    use crate::syscall::*;
    if !allowed {
        return ERROR_RIGHTS;
    }
    #[cfg(feature = "e24-headroom")]
    if reserved1 == FRAME_ADMIT_HEADROOM {
        if reserved2 != 0 || !(1..=MAX_FRAME_ADMISSION_FRAMES).contains(&total) {
            return ERROR_INVALID;
        }
        return match frames.admit_headroom(pid, total as usize) {
            Ok(admitted) => admitted as i64,
            Err(
                crate::memory::AdmissionError::NoCapacity | crate::memory::AdmissionError::NoRecord,
            ) => ERROR_NO_MEMORY,
            Err(_) => ERROR_INVALID,
        };
    }
    if reserved1 != 0 || reserved2 != 0 || !(1..=MAX_FRAME_ADMISSION_FRAMES).contains(&total) {
        return ERROR_INVALID;
    }
    match frames.admit(pid, total as usize) {
        Ok(()) => 0,
        Err(
            crate::memory::AdmissionError::NoCapacity | crate::memory::AdmissionError::NoRecord,
        ) => ERROR_NO_MEMORY,
        Err(_) => ERROR_INVALID,
    }
}

pub fn read_request(
    allowed: bool,
    reserved1: u64,
    reserved2: u64,
    copy: impl FnOnce(&mut [u8; crate::syscall::SPAWN_RESERVED_REQUEST_BYTES]) -> bool,
) -> Result<crate::syscall::SpawnReservedRequest, i64> {
    use crate::syscall::*;
    if !allowed {
        return Err(ERROR_RIGHTS);
    }
    if reserved1 != 0 || reserved2 != 0 {
        return Err(ERROR_INVALID);
    }
    let mut raw = [0; SPAWN_RESERVED_REQUEST_BYTES];
    if !copy(&mut raw) {
        return Err(ERROR_FAULT);
    }
    let request = SpawnReservedRequest::from_bytes(&raw);
    if request.program_and_flags & !SPAWN_PROGRAM_MASK & !(SPAWN_NO_SPAWN | SPAWN_ACCOUNTED_ONLY)
        != 0
        || request.copies_count > MAX_SPAWN_HANDLES as u64
        || !(1..=MAX_FRAME_ADMISSION_FRAMES).contains(&request.total_frames)
    {
        return Err(ERROR_INVALID);
    }
    Ok(request)
}

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use crate::{
        memory::{FrameAllocator, FrameOwner},
        syscall::*,
    };
    #[test]
    fn authority_precedes_bad_memory_and_reserved_words() {
        assert_eq!(
            read_request(false, 1, 1, |_| panic!("read before authority")),
            Err(-1)
        );
        assert_eq!(
            read_request(true, 1, 0, |_| panic!("read reserved request")),
            Err(-22)
        );
        assert_eq!(read_request(true, 0, 0, |_| false), Err(-14));
        for (flags, count, total, expected) in [
            (0, 0, 1, true),
            (SPAWN_NO_SPAWN, 64, MAX_FRAME_ADMISSION_FRAMES, true),
            (SPAWN_ACCOUNTED_ONLY, 1, 1, true),
            (SPAWN_ACCOUNTED_ONLY | SPAWN_NO_SPAWN, 1, 1, true),
            (SPAWN_ACCOUNTED_ONLY << 1, 1, 1, false),
            (SPAWN_ACCOUNTED_ONLY | SPAWN_PARENT_BOUND_V1, 1, 1, false),
            (SPAWN_CONSOLE, 0, 1, false),
            (0, 65, 1, false),
            (0, 0, 0, false),
            (0, 0, MAX_FRAME_ADMISSION_FRAMES + 1, false),
        ] {
            let request = SpawnReservedRequest {
                program_and_flags: flags,
                copies_address: u64::MAX,
                copies_count: count,
                total_frames: total,
            };
            let result = read_request(true, 0, 0, |out| {
                *out = request.to_bytes();
                true
            });
            assert_eq!(result.is_ok(), expected);
        }
    }
    #[test]
    fn self_refusals_preserve_retry_and_owned_frame_accounting() {
        let mut frames = FrameAllocator::new();
        frames.add_usable(4096, 9 * 4096);
        frames
            .allocate_contiguous(2, FrameOwner::UserPage(7))
            .unwrap();
        assert_eq!(admit_self(&mut frames, 7, false, 0, 1, 1), -1);
        for total in [0, 1, MAX_FRAME_ADMISSION_FRAMES + 1] {
            assert_eq!(admit_self(&mut frames, 7, true, total, 0, 0), -22);
        }
        assert_eq!(admit_self(&mut frames, 7, true, 9, 0, 0), -12);
        assert_eq!(frames.reservation(7), None);
        assert_eq!(admit_self(&mut frames, 7, true, 8, 0, 0), 0);
        assert_eq!(frames.reservation(7), Some((8, 2)));
        assert_eq!(frames.allocated_frames(), 2);
        assert_eq!(admit_self(&mut frames, 7, true, 8, 0, 0), -22);
        assert_eq!(admit_self(&mut frames, 7, false, 8, 0, 0), -1);
        assert_eq!(frames.reservation(7), Some((8, 2)));
    }
}

#[cfg(all(test, not(feature = "e24-headroom")))]
mod headroom_off_tests {
    use super::*;
    use crate::memory::{FrameAllocator, FrameOwner};

    #[test]
    fn without_the_feature_every_nonzero_reserved1_is_refused_unchanged() {
        let mut f = FrameAllocator::new();
        f.add_usable(4096, 1025 * 4096);
        f.allocate_contiguous(48, FrameOwner::UserPage(1)).unwrap();
        for reserved1 in [1, 2, 3, u64::MAX] {
            assert_eq!(
                admit_self(&mut f, 1, true, 128, reserved1, 0),
                -22,
                "{reserved1}"
            );
            assert_eq!(f.reservation(1), None);
            assert_eq!(f.idle_reserved_frames(), 0);
            assert_eq!((f.free_frames(), f.allocated_frames()), (976, 48));
        }
        assert_eq!(admit_self(&mut f, 1, true, 176, 0, 0), 0);
    }
}

#[cfg(all(test, feature = "e24-headroom"))]
mod headroom_hostile_tests;

#[cfg(all(test, feature = "e24-headroom"))]
#[test]
fn init_requests_the_kernel_headroom_flag() {
    // Init and kernel share this tree; the flag is not in absd-abi.
    let init = include_str!("../user/src/bin/init.rs");
    let expected = format!("const FRAME_ADMIT_HEADROOM: u64 = {FRAME_ADMIT_HEADROOM};");
    assert_eq!(init.matches(&expected).count(), 1);
}

#[cfg(all(test, feature = "e24-headroom"))]
mod e24_headroom_tests {
    use super::*;
    use crate::{
        memory::{AdmissionError, FrameAllocator, FrameOwner},
        syscall::*,
    };

    /// 48 pre-owned frames like E20's init: 34 user, 6 tables, 8 stack.
    fn owner_with_48(frames: usize) -> FrameAllocator {
        let mut f = FrameAllocator::new();
        f.add_usable(4096, (frames as u64 + 1) * 4096);
        f.allocate_contiguous(34, FrameOwner::UserPage(1)).unwrap();
        f.allocate_contiguous(6, FrameOwner::PageTable(1)).unwrap();
        f.allocate_contiguous(8, FrameOwner::KernelStack(1))
            .unwrap();
        f
    }

    #[test]
    fn headroom_is_relative_to_complete_current_ownership() {
        let mut f = owner_with_48(1024);
        assert_eq!(
            admit_self(&mut f, 1, true, 128, FRAME_ADMIT_HEADROOM, 0),
            176
        );
        assert_eq!(f.reservation(1), Some((176, 48)));
        assert_eq!(f.idle_reserved_frames(), 128);
        // Exactly the headroom is backed; the next frame is the reservation cap.
        f.allocate_contiguous(128, FrameOwner::UserPage(1)).unwrap();
        assert_eq!(f.idle_reserved_frames(), 0);
        assert_eq!(f.allocate(FrameOwner::UserPage(1)), None);
        assert!(f.admission_accounting().consistent);
    }

    #[test]
    fn total_mode_is_compliant_yet_not_viable_for_the_same_demand() {
        // ObligationViability.budget_compliance_does_not_imply_viability:
        // an accepted total of 128 leaves 80 idle for a 128-frame demand.
        let mut old = owner_with_48(1024);
        assert_eq!(admit_self(&mut old, 1, true, 128, 0, 0), 0);
        assert_eq!(old.idle_reserved_frames(), 80);
        assert_eq!(old.allocate_contiguous(128, FrameOwner::UserPage(1)), None);
        // preserves_required_reserve_implies_viable: the reserve is the demand.
        let mut new = owner_with_48(1024);
        assert_eq!(
            admit_self(&mut new, 1, true, 128, FRAME_ADMIT_HEADROOM, 0),
            176
        );
        assert!(
            new.allocate_contiguous(128, FrameOwner::UserPage(1))
                .is_some()
        );
    }

    #[test]
    fn authority_precedes_flag_size_and_state() {
        let mut f = owner_with_48(1024);
        for (headroom, r2) in [(128, 0), (0, 0), (u64::MAX, 7)] {
            assert_eq!(
                admit_self(&mut f, 1, false, headroom, FRAME_ADMIT_HEADROOM, r2),
                -1
            );
        }
        assert_eq!(f.reservation(1), None);
        assert_eq!(f.idle_reserved_frames(), 0);
    }

    #[test]
    fn malformed_headroom_refuses_without_state_change() {
        let mut f = owner_with_48(1024);
        for (headroom, r1, r2) in [
            (0, FRAME_ADMIT_HEADROOM, 0),
            (128, FRAME_ADMIT_HEADROOM, 1),
            (128, 2, 0),
            (128, FRAME_ADMIT_HEADROOM | 2, 0),
            (MAX_FRAME_ADMISSION_FRAMES + 1, FRAME_ADMIT_HEADROOM, 0),
            // 48 owned + MAX exceeds the per-record maximum.
            (MAX_FRAME_ADMISSION_FRAMES, FRAME_ADMIT_HEADROOM, 0),
        ] {
            assert_eq!(
                admit_self(&mut f, 1, true, headroom, r1, r2),
                -22,
                "{headroom} {r1} {r2}"
            );
        }
        assert_eq!(f.reservation(1), None);
        assert_eq!(f.idle_reserved_frames(), 0);
        assert_eq!(f.admit_headroom(1, 0), Err(AdmissionError::Invalid));
        assert_eq!(f.admit_headroom(0, 1), Err(AdmissionError::Invalid));
        assert_eq!(
            f.admit_headroom(1, usize::MAX),
            Err(AdmissionError::Invalid)
        );
        assert_eq!(
            admit_self(&mut f, 1, true, 128, FRAME_ADMIT_HEADROOM, 0),
            176
        );
    }

    #[test]
    fn second_admission_cannot_top_up_backing() {
        let mut f = owner_with_48(1024);
        assert_eq!(
            admit_self(&mut f, 1, true, 128, FRAME_ADMIT_HEADROOM, 0),
            176
        );
        assert_eq!(
            admit_self(&mut f, 1, true, 64, FRAME_ADMIT_HEADROOM, 0),
            -22
        );
        assert_eq!(admit_self(&mut f, 1, true, 512, 0, 0), -22);
        assert_eq!(f.reservation(1), Some((176, 48)));
        assert_eq!(f.idle_reserved_frames(), 128);
        assert!(f.admission_accounting().consistent);
    }

    #[test]
    fn headroom_cannot_steal_another_reservation_or_exceed_quota() {
        let mut f = owner_with_48(400);
        f.allocate_contiguous(2, FrameOwner::UserPage(2)).unwrap();
        // pid 2 reserves 300 total: 298 idle of the 350 unallocated frames.
        assert_eq!(admit_self(&mut f, 2, true, 300, 0, 0), 0);
        assert_eq!(f.idle_reserved_frames(), 298);
        // 52 unreserved frames remain; 53 must refuse, 52 must succeed.
        assert_eq!(
            admit_self(&mut f, 1, true, 53, FRAME_ADMIT_HEADROOM, 0),
            -12
        );
        assert_eq!(f.reservation(1), None);
        assert_eq!(f.idle_reserved_frames(), 298);
        assert_eq!(
            admit_self(&mut f, 1, true, 52, FRAME_ADMIT_HEADROOM, 0),
            100
        );
        assert_eq!(f.idle_reserved_frames(), 350);
        assert_eq!(f.allocate(FrameOwner::UserPage(3)), None);
        assert!(f.admission_accounting().consistent);
        // Quota counts too: a quota-limited allocator has no unreserved room.
        let mut q = owner_with_48(1024);
        q.set_quota(Some(100));
        assert_eq!(
            admit_self(&mut q, 1, true, 53, FRAME_ADMIT_HEADROOM, 0),
            -12
        );
        assert_eq!(
            admit_self(&mut q, 1, true, 52, FRAME_ADMIT_HEADROOM, 0),
            100
        );
    }

    #[test]
    fn retired_or_undesignated_holder_cannot_admit_headroom() {
        let mut gate = BootstrapAdmission::new();
        gate.designate(1);
        assert!(gate.allowed(1, true));
        assert!(!gate.allowed(2, true));
        gate.retire(1);
        let mut f = owner_with_48(1024);
        assert_eq!(
            admit_self(
                &mut f,
                1,
                gate.allowed(1, true),
                128,
                FRAME_ADMIT_HEADROOM,
                0
            ),
            -1
        );
        assert_eq!(f.reservation(1), None);
    }
}
