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
use crate::{
    object::PipeId,
    program::{ServedReadyProbe, TransportReplacement},
};

pub const MIN_SERVED_RAM_BYTES: u64 = 268435456;

pub struct BootstrapAdmission {
    init: Option<u64>,
    stream: Option<PipeId>,
    bound: bool,
    closed: bool,
    /// The designated init has exited; nothing it held survives.
    retired: bool,
    probe: ServedReadyProbe,
    replacement: TransportReplacement,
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
            retired: false,
            probe: ServedReadyProbe::new(),
            replacement: TransportReplacement::new(),
        }
    }
    pub fn designate(&mut self, pid: u64) {
        assert!(self.init.is_none() && !self.closed);
        self.init = Some(pid);
    }
    pub fn allowed(&self, pid: u64, granted: bool) -> bool {
        cfg!(absd_mutant_frame_authority) || (granted && self.init == Some(pid) && !self.closed)
    }
    /// Whether `pid` may present a reserved-spawn request at all: bootstrap
    /// admission, or an outstanding exact transport replacement grant. This
    /// precedes every argument and caller-memory observation.
    pub fn may_request(&self, pid: u64, granted: bool) -> bool {
        self.allowed(pid, granted) || self.replacement_holder(pid) && self.replacement.pending()
    }
    /// Whether this reserved spawn is admitted: during bootstrap any, after
    /// it only the granted replacement of a settled, reaped served transport.
    pub fn spawn_allowed(&self, pid: u64, granted: bool, program: u64, frames: u64) -> bool {
        self.allowed(pid, granted)
            || self.replacement_holder(pid) && self.replacement.permits(program, frames)
    }
    /// The publication gate, in the publishing kernel turn, for a child
    /// holding `reserved` frames (`None`: no reservation). A declared-image
    /// construction carries its own authority; any other reservation needs
    /// the same admission as [`Self::spawn_allowed`], so a granted transport
    /// replacement can also be published.
    pub fn publish_allowed(
        &self,
        pid: u64,
        granted: bool,
        declared: bool,
        program: u64,
        reserved: Option<u64>,
    ) -> bool {
        match reserved {
            Some(frames) if !declared => self.spawn_allowed(pid, granted, program, frames),
            _ => true,
        }
    }
    /// A reserved construction by `parent` was published as `child`.
    pub fn constructed(&mut self, parent: u64, child: u64, program: u64, frames: u64) {
        if self.replacement_holder(parent) {
            self.replacement.constructed(program, child, frames);
        }
    }
    /// `parent`'s exact wait consumed `child`; `released` is whether the
    /// kernel had already retired the child's frame reservation.
    pub fn reaped(&mut self, parent: u64, child: u64, released: bool) {
        if self.replacement_holder(parent) {
            self.replacement.reaped(child, released);
        }
    }
    fn replacement_holder(&self, pid: u64) -> bool {
        self.init == Some(pid) && !self.retired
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
            self.retired = true;
            self.stream = None;
            self.replacement.clear();
        }
    }
}

pub use crate::frame_geometry::construction_frames;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{elf, layout};
    const READY: &[u8] = b"SSH LISTENING port=22 authorized_keys=1 preauth_per_source=2\n";
    /// Irreversible except exact replacement of a settled, reaped served
    /// transport (see `replacement_tests`): no other admission reopens.
    #[test]
    fn ready_is_bound_incremental_and_irreversible_except_exact_transport_replacement() {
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
    fn closed_gate_admits_no_request_without_a_replacement_grant() {
        use crate::program::{EXTERNAL_WORKLOAD, SSH_TRANSPORT};
        let mut gate = BootstrapAdmission::new();
        let pipe = PipeId::for_tests(1);
        gate.designate(42);
        gate.bind(42, pipe);
        assert!(gate.delivered(42, pipe, READY));
        for program in [SSH_TRANSPORT, EXTERNAL_WORKLOAD, 0] {
            assert!(!gate.spawn_allowed(42, true, program, 1));
        }
        assert!(!gate.may_request(42, true));
        assert_eq!(
            read_request(gate.may_request(42, false), 0, 0, |_| panic!("read")),
            Err(-1)
        );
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

#[cfg(test)]
mod replacement_tests {
    //! R16: exact replacement of a settled, reaped served transport is the
    //! only admission after the bootstrap gate closes.
    use super::*;
    use crate::program::{EXTERNAL_WORKLOAD, SSH_TRANSPORT};
    const READY: &[u8] = b"LOCAL READY boot=00112233445566778899aabbccddeeff enrolled=1\n";
    const FRAMES: u64 = 9355;
    const LOGD: u64 = crate::program::EXTERNAL_READER;

    /// Init 1 constructs the transport (pid 3) during bootstrap, then reads
    /// the worker's ready record: the gate is closed.
    fn closed_with_live_transport() -> BootstrapAdmission {
        let mut gate = BootstrapAdmission::new();
        let pipe = PipeId::for_tests(1);
        gate.designate(1);
        assert!(gate.spawn_allowed(1, true, SSH_TRANSPORT, FRAMES));
        gate.constructed(1, 3, SSH_TRANSPORT, FRAMES);
        gate.bind(1, pipe);
        assert!(gate.delivered(1, pipe, READY));
        assert!(!gate.allowed(1, true));
        gate
    }

    #[test]
    fn spawn_ready_reap_then_replacement_admitted() {
        let mut gate = closed_with_live_transport();
        assert!(!gate.may_request(1, false));
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
        gate.reaped(1, 3, true);
        assert!(gate.may_request(1, false));
        assert!(gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
        assert!(gate.spawn_allowed(1, false, SSH_TRANSPORT, 1));
        gate.constructed(1, 7, SSH_TRANSPORT, FRAMES);
        // Each successor is itself replaceable once settled: the bounded
        // automatic restart can run its whole budget.
        gate.reaped(1, 7, true);
        assert!(gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
    }

    #[test]
    fn replacement_before_the_reap_is_settled_is_refused() {
        let mut gate = closed_with_live_transport();
        // Reservation not yet retired: the reap is not settled.
        gate.reaped(1, 3, false);
        assert!(!gate.may_request(1, false));
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
        // Another child, or another parent's wait, settles nothing.
        gate.reaped(1, 4, true);
        gate.reaped(2, 3, true);
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
        gate.reaped(1, 3, true);
        assert!(gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
    }

    /// The publication gate applies the same rule as the request: a granted
    /// replacement publishes; nothing else reserved does after closure.
    #[test]
    fn granted_replacement_passes_the_publication_gate() {
        let mut gate = closed_with_live_transport();
        assert!(!gate.publish_allowed(1, false, false, SSH_TRANSPORT, Some(FRAMES)));
        gate.reaped(1, 3, true);
        assert!(gate.publish_allowed(1, false, false, SSH_TRANSPORT, Some(FRAMES)));
        assert!(!gate.publish_allowed(1, false, false, SSH_TRANSPORT, Some(FRAMES + 1)));
        assert!(!gate.publish_allowed(1, false, false, EXTERNAL_WORKLOAD, Some(1)));
        assert!(!gate.publish_allowed(2, false, false, SSH_TRANSPORT, Some(FRAMES)));
        // Unreserved and declared-image children are not this gate's.
        assert!(gate.publish_allowed(1, false, false, EXTERNAL_WORKLOAD, None));
        assert!(gate.publish_allowed(1, false, true, EXTERNAL_WORKLOAD, Some(1)));
        gate.constructed(1, 7, SSH_TRANSPORT, FRAMES);
        assert!(!gate.publish_allowed(1, false, false, SSH_TRANSPORT, Some(FRAMES)));
    }

    /// Reserved logd and worker constructions during bootstrap never
    /// displace the live transport, and reaping them grants nothing.
    #[test]
    fn other_reserved_constructions_do_not_displace_the_transport() {
        let larger = FRAMES * 2;
        let mut gate = BootstrapAdmission::new();
        let pipe = PipeId::for_tests(1);
        gate.designate(1);
        gate.constructed(1, 3, SSH_TRANSPORT, FRAMES);
        gate.constructed(1, 5, EXTERNAL_WORKLOAD, larger);
        gate.constructed(1, 6, LOGD, larger);
        gate.bind(1, pipe);
        assert!(gate.delivered(1, pipe, READY));
        gate.reaped(1, 5, true);
        gate.reaped(1, 6, true);
        assert!(!gate.may_request(1, false));
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, 1));
        gate.reaped(1, 3, true);
        assert!(gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES + 1));
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, larger));
    }

    /// Only the designated init records a construction (L14).
    #[test]
    fn another_parents_construction_does_not_displace_the_transport() {
        let mut gate = closed_with_live_transport();
        gate.constructed(2, 9, SSH_TRANSPORT, FRAMES);
        gate.reaped(1, 9, true);
        gate.reaped(2, 9, true);
        assert!(!gate.may_request(1, false));
        gate.reaped(1, 3, true);
        assert!(gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
    }

    /// Retirement closes the rule for good, whatever arrives later (L9).
    #[test]
    fn nothing_reopens_after_the_holder_retires() {
        let mut gate = closed_with_live_transport();
        gate.retire(1);
        gate.reaped(1, 3, true);
        gate.constructed(1, 7, SSH_TRANSPORT, FRAMES);
        gate.reaped(1, 7, true);
        assert!(!gate.may_request(1, false));
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
    }

    #[test]
    fn replacement_of_a_different_program_is_refused() {
        let mut gate = closed_with_live_transport();
        gate.reaped(1, 3, true);
        for program in [EXTERNAL_WORKLOAD, LOGD, SSH_TRANSPORT + 1, 0] {
            assert!(!gate.spawn_allowed(1, false, program, FRAMES), "{program}");
        }
    }

    #[test]
    fn replacement_larger_than_the_reaped_reservation_is_refused() {
        let mut gate = closed_with_live_transport();
        gate.reaped(1, 3, true);
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES + 1));
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, 0));
        assert!(gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
    }

    #[test]
    fn second_concurrent_replacement_is_refused() {
        let mut gate = closed_with_live_transport();
        gate.reaped(1, 3, true);
        gate.constructed(1, 7, SSH_TRANSPORT, FRAMES - 10);
        assert!(!gate.may_request(1, false));
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
        // The successor's own grant is bounded by what it was given.
        gate.reaped(1, 7, true);
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES));
        assert!(gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES - 10));
    }

    #[test]
    fn non_transport_service_is_still_refused_after_closure() {
        let mut gate = closed_with_live_transport();
        // No grant: every request is refused before memory is read.
        assert_eq!(
            read_request(gate.may_request(1, true), 0, 0, |_| panic!("read")),
            Err(-1)
        );
        gate.reaped(1, 3, true);
        assert!(!gate.spawn_allowed(1, false, LOGD, 1));
        assert!(!gate.spawn_allowed(1, false, EXTERNAL_WORKLOAD, 1));
        // Self admission never reopens.
        let mut frames = crate::memory::FrameAllocator::new();
        frames.add_usable(4096, 9 * 4096);
        assert_eq!(
            admit_self(&mut frames, 1, gate.allowed(1, true), 4, 0, 0),
            -1
        );
        // Only the designated init holds the grant, and not after it exits.
        assert!(!gate.may_request(2, true) && !gate.spawn_allowed(2, true, SSH_TRANSPORT, FRAMES));
        gate.retire(1);
        assert!(
            !gate.may_request(1, false) && !gate.spawn_allowed(1, false, SSH_TRANSPORT, FRAMES)
        );
    }

    #[test]
    #[cfg(feature = "frame-admission-core")]
    fn the_grant_is_backed_by_frames_the_reap_returned() {
        use crate::memory::{FrameAllocator, FrameOwner};
        // 16 frames: the transport reserves 12 and uses 5.
        let mut f = FrameAllocator::new();
        f.add_usable(4096, 17 * 4096);
        let mut gate = BootstrapAdmission::new();
        let pipe = PipeId::for_tests(1);
        gate.designate(1);
        f.admit(3, 12).unwrap();
        gate.constructed(1, 3, SSH_TRANSPORT, 12);
        let used: [_; 5] = core::array::from_fn(|_| f.allocate(FrameOwner::UserPage(3)).unwrap());
        gate.bind(1, pipe);
        assert!(gate.delivered(1, pipe, READY));
        // Until the frames come back the successor cannot fit, and the
        // kernel reports the reservation unreleased: no grant.
        assert!(f.admit(7, 12).is_err());
        gate.reaped(1, 3, f.reservation(3).is_none());
        assert!(!gate.spawn_allowed(1, false, SSH_TRANSPORT, 12));
        for frame in used {
            f.free(frame, FrameOwner::UserPage(3)).unwrap();
        }
        f.retire_reservation(3).unwrap();
        gate.reaped(1, 3, f.reservation(3).is_none());
        assert!(gate.spawn_allowed(1, false, SSH_TRANSPORT, 12));
        // The successor's reservation fits exactly in what was returned.
        f.admit(7, 12).unwrap();
        assert!(f.admission_accounting().consistent);
    }
}
