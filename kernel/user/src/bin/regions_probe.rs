//! Dedicated ordinary-geometry native check. Requires enough physical RAM;
//! a large permitted virtual window is not itself a backing promise.
#![no_std]
#![no_main]
use absd_abi::layout::USER_HEAP_BASE;
use absd_abi::syscall::MAX_MAP_PAGES;
use absd_user::{Error, MultiStart, frame_stats, map, unmap};
use core::fmt::Write as _;
absd_user::multi_entry!(main);
const PAGE: usize = 4096;
const DATA_PAGES: usize = 65 * 1024 * 1024 / PAGE;
const CHUNKS: usize = DATA_PAGES / MAX_MAP_PAGES as usize;
const LEAVES: u64 = 33;
fn pattern(page: usize, word: usize) -> u64 {
    0x2550_0000_0000_0000 ^ ((page as u64) << 16) ^ word as u64
}
enum Failure {
    Refused {
        chunk: usize,
        free: u64,
        allocated: u64,
    },
    Check(&'static str),
}
fn run() -> Result<(), Failure> {
    let mut chunks = [core::ptr::null_mut::<u8>(); CHUNKS];
    // Touch the complete pointer array before the baseline snapshot. The
    // dedicated process has no other allocator or concurrent memory writer.
    core::hint::black_box(&mut chunks);
    let before = frame_stats().map_err(|_| Failure::Check("initial frames"))?;
    for (chunk_index, chunk) in chunks.iter_mut().enumerate() {
        *chunk = match map(MAX_MAP_PAGES) {
            Ok(pointer) => pointer,
            Err(Error::NoMemory) => {
                let now = frame_stats().map_err(|_| Failure::Check("refusal frames"))?;
                return Err(Failure::Refused {
                    chunk: chunk_index,
                    free: now.free_frames,
                    allocated: now.allocated_frames,
                });
            }
            Err(_) => return Err(Failure::Check("map error")),
        };
        if *chunk as u64 != USER_HEAP_BASE + (chunk_index as u64 * MAX_MAP_PAGES * PAGE as u64) {
            return Err(Failure::Check("lowest run"));
        }
        for page in 0..MAX_MAP_PAGES as usize {
            let global_page = chunk_index * MAX_MAP_PAGES as usize + page;
            for word in 0..PAGE / 8 {
                let pointer = unsafe { chunk.add(page * PAGE + word * 8).cast::<u64>() };
                if unsafe { pointer.read_volatile() } != 0 {
                    return Err(Failure::Check("initial zero"));
                }
                unsafe {
                    pointer.write_volatile(pattern(global_page, word));
                }
            }
        }
    }
    // Verify all bytes after all mappings exist, detecting accidental aliases.
    for (chunk_index, chunk) in chunks.iter().enumerate() {
        for page in 0..MAX_MAP_PAGES as usize {
            let global_page = chunk_index * MAX_MAP_PAGES as usize + page;
            for word in 0..PAGE / 8 {
                let pointer = unsafe { chunk.add(page * PAGE + word * 8).cast::<u64>() };
                if unsafe { pointer.read_volatile() } != pattern(global_page, word) {
                    return Err(Failure::Check("complete readback"));
                }
            }
        }
    }
    let mapped = frame_stats().map_err(|_| Failure::Check("mapped frames"))?;
    if mapped.allocated_frames != before.allocated_frames + DATA_PAGES as u64 + LEAVES
        || mapped.free_frames + DATA_PAGES as u64 + LEAVES != before.free_frames
    {
        return Err(Failure::Check("exact data/table charge"));
    }
    let hole = CHUNKS / 2;
    unmap(chunks[hole], MAX_MAP_PAGES).map_err(|_| Failure::Check("open hole"))?;
    if unmap(chunks[hole], 1) != Err(Error::Invalid) {
        return Err(Failure::Check("hole is unmapped"));
    }
    let replacement = map(MAX_MAP_PAGES).map_err(|_| Failure::Check("refill hole"))?;
    if replacement != chunks[hole] {
        return Err(Failure::Check("hole reuse"));
    }
    for word in 0..MAX_MAP_PAGES as usize * PAGE / 8 {
        if unsafe { replacement.cast::<u64>().add(word).read_volatile() } != 0 {
            return Err(Failure::Check("hole zero on reuse"));
        }
    }
    for chunk in chunks {
        unmap(chunk, MAX_MAP_PAGES).map_err(|_| Failure::Check("drain data"))?;
    }
    let after = frame_stats().map_err(|_| Failure::Check("drained frames"))?;
    // Successful mappings retain their 33 empty leaves until process teardown;
    // that terminal path must then emit the canonical zero-frame result.
    if after.allocated_frames != before.allocated_frames + LEAVES
        || after.free_frames + LEAVES != before.free_frames
    {
        return Err(Failure::Check("retained table charge"));
    }
    Ok(())
}
fn main(start: MultiStart<'_>) -> i32 {
    let mut console = start.console;
    match run() {
        Ok(()) => {
            let _ = writeln!(
                console,
                "REGIONS NATIVE OK data_pages=16640 leaves=33 bytes=68157440 holes=checked"
            );
            0
        }
        Err(Failure::Refused {
            chunk,
            free,
            allocated,
        }) => {
            let _ = writeln!(
                console,
                "REGIONS NATIVE REFUSED chunk={chunk} free={free} allocated={allocated}"
            );
            17
        }
        Err(Failure::Check(step)) => {
            let _ = writeln!(console, "REGIONS NATIVE FAILED at {step}");
            1
        }
    }
}
