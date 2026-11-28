//! The red zone at the bottom of a process kernel stack.
//!
//! A kernel stack is contiguous identity-mapped frames with nothing unmapped
//! below it; the frame underneath usually belongs to the same process's user
//! stack, so a frame chain that runs off the end rewrites user memory without
//! a fault (#232: init returned to address 0 after a spawn). Fresh stacks are
//! filled with [`CANARY`]. The lowest [`RED_ZONE_BYTES`] are never supposed
//! to be reached: the kernel checks them on syscall return, when a task
//! leaves its CPU and when the stack is released, and stops with a named
//! report if any byte changed.
//!
//! What this detects: an overflow that writes at least one byte of the zone.
//! It detects after the write, so it turns silent corruption into a stop; it
//! does not prevent the write, and it is not a guard page.
//!
//! Whether an overflow can pass the zone without writing in it depends on the
//! code. A chain of frames smaller than a page pushes a return address in
//! every frame, so it cannot cross 4096 bytes untouched. A single frame of a
//! page or more can, unless the compiler probes it. The kernel is built for
//! the host target x86_64-unknown-linux-gnu, whose rustc emits an inline
//! probe (`sub $0x1000,%rsp; movq $0,(%rsp)`) for every page of a large
//! frame; no stack protector is enabled. That is a property of the linked
//! kernel, not of this module: `make kernel-stack-estimate` reports any
//! frame step of a page or more without a probe (none at this commit, in
//! either build mode). Hand-written assembly is not probed, and a wild write
//! through a pointer below the base is not a stack overflow and is not seen.
//!
//! Not covered: the CPU-owned entry and transition stacks, the double-fault
//! IST stack, the boot stack and anything that runs only on them (the idle
//! loop, AP kernel-only work); those are not process kernel stacks and have
//! no red zone. An interrupt or fault taken from user mode whose handler
//! returns straight to user mode (user stack growth is one) runs on the
//! process kernel stack but passes none of the three checks; a breach it
//! caused stays in the zone and is reported at that process's next syscall
//! return, switch or exit.

/// The byte every fresh kernel stack is filled with.
pub const CANARY: u8 = 0xa5;
/// Bytes at the bottom of each kernel stack that must stay [`CANARY`].
pub const RED_ZONE_BYTES: usize = 4096;

/// The offset from the stack's base of the lowest byte in `zone` that is no
/// longer [`CANARY`]: how close to the base the stack came. `None` when the
/// zone is intact.
pub fn breach(zone: &[u8]) -> Option<usize> {
    const WORD: usize = core::mem::size_of::<u64>();
    const FULL: u64 = u64::from_ne_bytes([CANARY; WORD]);
    let mut offset = 0;
    while offset + WORD <= zone.len() {
        let word = u64::from_ne_bytes(zone[offset..offset + WORD].try_into().unwrap());
        if word != FULL {
            break;
        }
        offset += WORD;
    }
    zone[offset..]
        .iter()
        .position(|&byte| byte != CANARY)
        .map(|index| offset + index)
}

/// The qualification fixture (`kernel-stack-overflow-test`, test-init
/// kernels) recurses in fixed frames of this many bytes...
pub const DIVE_FRAME_BYTES: u64 = 256;
/// ...so each level costs this much stack: the frame and its return address.
pub const DIVE_LEVEL_BYTES: u64 = DIVE_FRAME_BYTES + 8;

// One level is a small fixed fraction of the fixture's 2048-byte margin.
const _: () = assert!(DIVE_LEVEL_BYTES == 264 && DIVE_LEVEL_BYTES * 4 < RED_ZONE_BYTES as u64 / 2);

/// The lowest address the fixture may write: half-way into the red zone.
pub const fn dive_floor(base: u64) -> u64 {
    base + RED_ZONE_BYTES as u64 / 2
}

/// The fixture's rule, for the host: entered with its return address at
/// `return_slot`, how many levels run and the lowest address written. A level
/// whose frame starts at `rsp` recurses only if `rsp - DIVE_LEVEL_BYTES` is
/// not below `floor`. The assembly in src/sched.rs implements exactly this.
pub fn dive_extent(return_slot: u64, floor: u64) -> (u64, u64) {
    let mut rsp = return_slot - DIVE_FRAME_BYTES;
    let mut levels = 1;
    while rsp - DIVE_LEVEL_BYTES >= floor {
        rsp -= DIVE_LEVEL_BYTES;
        levels += 1;
    }
    (levels, rsp)
}

/// FNV-1a, for comparing a page before and after.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_untouched_zone_is_intact() {
        assert_eq!(breach(&[CANARY; RED_ZONE_BYTES]), None);
        assert_eq!(breach(&[]), None);
        assert_eq!(breach(&[CANARY; 13]), None);
    }

    #[test]
    fn every_single_changed_byte_is_found_at_its_offset() {
        for offset in 0..RED_ZONE_BYTES {
            let mut zone = [CANARY; RED_ZONE_BYTES];
            zone[offset] = 0;
            assert_eq!(breach(&zone), Some(offset));
        }
    }

    #[test]
    fn the_lowest_changed_byte_is_reported() {
        let mut zone = [CANARY; RED_ZONE_BYTES];
        zone[4095] = 0;
        zone[2049] = 0x5a;
        zone[3000] = 0;
        assert_eq!(breach(&zone), Some(2049));
    }

    #[test]
    fn a_stack_probe_or_a_return_address_in_the_zone_is_a_breach() {
        // What a frame crossing the zone leaves: one zero quadword (a stack
        // probe) or one code address, the rest untouched.
        let mut probed = [CANARY; RED_ZONE_BYTES];
        probed[1024..1032].copy_from_slice(&0u64.to_ne_bytes());
        assert_eq!(breach(&probed), Some(1024));
        let mut returned = [CANARY; RED_ZONE_BYTES];
        returned[4088..4096].copy_from_slice(&0x0010_4a5cu64.to_le_bytes());
        assert_eq!(breach(&returned), Some(4088));
    }

    #[test]
    fn a_zone_that_is_not_a_whole_number_of_words_is_scanned_to_its_end() {
        let mut zone = [CANARY; 21];
        zone[20] = 0;
        assert_eq!(breach(&zone), Some(20));
    }

    #[test]
    fn the_fixture_writes_inside_the_zone_and_never_below_its_floor() {
        let base = 0x0070_0000u64;
        let floor = dive_floor(base);
        assert_eq!(floor, base + 2048);
        // Every entry depth a 32 KiB stack allows, at every byte alignment.
        for return_slot in (floor + DIVE_LEVEL_BYTES)..(floor + DIVE_LEVEL_BYTES + 4096) {
            let (levels, lowest) = dive_extent(return_slot, floor);
            assert!(lowest >= floor, "{return_slot:#x} wrote below the floor");
            assert!(
                lowest < floor + DIVE_LEVEL_BYTES,
                "{return_slot:#x} stopped short"
            );
            assert!(lowest >= base && lowest + 8 <= base + RED_ZONE_BYTES as u64);
            assert_eq!(
                return_slot - lowest,
                DIVE_FRAME_BYTES + (levels - 1) * DIVE_LEVEL_BYTES
            );
        }
        let top = base + 8 * 4096;
        let (levels, lowest) = dive_extent(top - 0x400, floor);
        assert!(levels > 100 && lowest >= floor);
    }

    #[test]
    fn the_page_digest_sees_any_single_byte_change() {
        let page = [0x11u8; 4096];
        let digest = fnv1a(&page);
        assert_eq!(digest, fnv1a(&page));
        for offset in [0, 1, 2047, 4095] {
            let mut changed = page;
            changed[offset] ^= 1;
            assert_ne!(fnv1a(&changed), digest);
        }
        assert_eq!(fnv1a(&[]), 0xcbf2_9ce4_8422_2325);
    }

    #[test]
    fn the_zone_is_one_page_and_the_canary_is_not_a_plausible_stack_value() {
        assert_eq!(RED_ZONE_BYTES, 4096);
        // Not zero (probes, cleared locals) and not a canonical address.
        assert_eq!(u64::from_ne_bytes([CANARY; 8]), 0xa5a5_a5a5_a5a5_a5a5);
    }
}
