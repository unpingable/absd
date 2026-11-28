extern crate alloc;
#[path = "../runtime/src/staged_image.rs"]
mod staged_image;
use staged_image::{CHUNK_BYTES, MAX_IMAGE_BYTES, Reader, Staging};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
thread_local! {
    static REFUSE_BUFFER: Cell<bool> = const { Cell::new(false) };
    static ALLOCATION: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}
struct TrackingAllocator;
#[global_allocator]
static ALLOCATOR: TrackingAllocator = TrackingAllocator;
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == CHUNK_BYTES && REFUSE_BUFFER.with(|state| state.get()) {
            return std::ptr::null_mut();
        }
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            ALLOCATION.with(|state| {
                if let Some((current, peak)) = state.get() {
                    let current = current + layout.size();
                    state.set(Some((current, current.max(peak))));
                }
            });
        }
        pointer
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        ALLOCATION.with(|state| {
            if let Some((current, peak)) = state.get() {
                state.set(Some((current - layout.size(), peak)));
            }
        });
        unsafe { System.dealloc(pointer, layout) };
    }
}

// Generate a sparse ELF on demand: the test never allocates its whole image.
struct File {
    length: u64,
    max_read: usize,
    stop_at: u64,
    error: i64,
    largest_request: usize,
    reads: usize,
}
impl File {
    fn new(length: u64) -> Self {
        Self {
            length,
            max_read: usize::MAX,
            stop_at: u64::MAX,
            error: 0,
            largest_request: 0,
            reads: 0,
        }
    }
}
fn image_byte(offset: u64) -> u8 {
    const HEADER: [u8; 64] = {
        let mut h = [0; 64];
        h[0] = 0x7f;
        h[1] = b'E';
        h[2] = b'L';
        h[3] = b'F';
        h[4] = 2;
        h[5] = 1;
        h[6] = 1;
        h[16] = 2;
        h[18] = 62;
        h[20] = 1;
        h[26] = 0x40;
        h[32] = 64;
        h[54] = 56;
        h[56] = 1;
        h
    };
    const PROGRAM: [u8; 56] = {
        let mut p = [0; 56];
        p[0] = 1;
        p[4] = 5; // PT_LOAD, R+X
        p[18] = 0x40; // vaddr = 0x400000, offset = 0
        p[32] = 128; // file size = 128
        p[41] = 0x10; // memory size = 4096
        p[49] = 0x10; // alignment = 4096
        p
    };
    if offset < 64 {
        HEADER[offset as usize]
    } else if offset < 120 {
        PROGRAM[offset as usize - 64]
    } else {
        (offset.wrapping_mul(17) >> 7) as u8
    }
}
impl Reader for File {
    fn length(&self) -> u64 {
        self.length
    }
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, i64> {
        self.largest_request = self.largest_request.max(out.len());
        self.reads += 1;
        if offset >= self.stop_at {
            return if self.error == 0 {
                Ok(0)
            } else {
                Err(self.error)
            };
        }
        let count = out
            .len()
            .min(self.max_read)
            .min((self.length - offset) as usize)
            .min((self.stop_at - offset).min(usize::MAX as u64) as usize);
        for (i, byte) in out[..count].iter_mut().enumerate() {
            *byte = image_byte(offset + i as u64);
        }
        Ok(count)
    }
}
#[derive(Default)]
struct Kernel {
    next: u64,
    length: u64,
    begins: usize,
    loads: usize,
    commits: usize,
    aborts: usize,
    fail_begin: bool,
    fail_load: usize,
    fail_commit: bool,
}
impl Staging for Kernel {
    fn begin(&mut self, header: &[u8], length: u64) -> Result<u64, i64> {
        self.begins += 1;
        assert_eq!(header.len(), CHUNK_BYTES.min(length as usize));
        assert_eq!(&header[..4], b"\x7fELF");
        if self.fail_begin {
            return Err(-12);
        }
        self.length = length;
        Ok(99)
    }
    fn load(&mut self, token: u64, offset: u64, bytes: &[u8]) -> Result<(), i64> {
        assert_eq!(token, 99);
        assert_eq!(offset, self.next);
        assert!(bytes.len() <= CHUNK_BYTES && !bytes.is_empty());
        for (i, &byte) in bytes.iter().enumerate() {
            assert_eq!(byte, image_byte(offset + i as u64));
        }
        self.loads += 1;
        if self.loads == self.fail_load {
            return Err(-14);
        }
        self.next += bytes.len() as u64;
        Ok(())
    }
    fn commit(&mut self, token: u64) -> Result<u64, i64> {
        assert_eq!(token, 99);
        assert_eq!(self.next, self.length);
        self.commits += 1;
        if self.fail_commit { Err(-24) } else { Ok(777) }
    }
    fn abort(&mut self, token: u64) {
        assert_eq!(token, 99);
        self.aborts += 1;
    }
}
#[test]
fn image_beyond_old_heap_cap_streams_with_one_bounded_buffer() {
    let mut file = File::new((33 << 20) + 17);
    let mut kernel = Kernel::default();
    ALLOCATION.with(|state| state.set(Some((0, 0))));
    let outcome = staged_image::spawn(&mut file, &mut kernel);
    let (remaining, peak) = ALLOCATION.with(|state| state.replace(None).unwrap());
    assert_eq!(outcome, Ok(777));
    assert_eq!(remaining, 0);
    assert!(peak <= CHUNK_BYTES, "stream buffer peak {peak}");
    assert_eq!(kernel.next, file.length);
    assert_eq!(kernel.loads, (file.length as usize).div_ceil(CHUNK_BYTES));
    assert_eq!(file.largest_request, CHUNK_BYTES);
    assert_eq!(kernel.aborts, 0);
}
#[test]
fn positive_short_reads_are_accumulated_without_gaps() {
    let mut file = File::new((2 * CHUNK_BYTES + 7) as u64);
    file.max_read = 113;
    let mut kernel = Kernel::default();
    assert_eq!(staged_image::spawn(&mut file, &mut kernel), Ok(777));
    assert!(file.reads > kernel.loads);
    assert_eq!(kernel.aborts, 0);
}
#[test]
fn truncated_or_failed_stream_aborts_after_begin() {
    for error in [0, -5, -9] {
        let mut file = File::new((3 * CHUNK_BYTES) as u64);
        file.stop_at = (CHUNK_BYTES + 31) as u64;
        file.error = error;
        let mut kernel = Kernel::default();
        assert_eq!(
            staged_image::spawn(&mut file, &mut kernel),
            Err(if error == 0 { -5 } else { error })
        );
        assert_eq!(kernel.aborts, 1);
        assert_eq!(kernel.commits, 0);
    }
}
#[test]
fn initial_read_failure_never_begins() {
    let mut file = File::new(CHUNK_BYTES as u64);
    file.stop_at = 17;
    let mut kernel = Kernel::default();
    assert_eq!(staged_image::spawn(&mut file, &mut kernel), Err(-5));
    assert_eq!(kernel.begins, 0);
    assert_eq!(kernel.aborts, 0);
}
#[test]
fn begin_refusal_never_loads_or_commits() {
    let mut file = File::new(CHUNK_BYTES as u64);
    let mut kernel = Kernel {
        fail_begin: true,
        ..Kernel::default()
    };
    assert_eq!(staged_image::spawn(&mut file, &mut kernel), Err(-12));
    assert_eq!(kernel.loads, 0);
    assert_eq!(kernel.commits, 0);
    assert_eq!(kernel.aborts, 0);
}
#[test]
fn load_and_commit_refusal_always_abort() {
    for fail_load in [1, 2, 0] {
        let mut file = File::new((2 * CHUNK_BYTES) as u64);
        let mut kernel = Kernel {
            fail_load,
            fail_commit: fail_load == 0,
            ..Kernel::default()
        };
        assert_eq!(
            staged_image::spawn(&mut file, &mut kernel),
            Err(if fail_load == 0 { -24 } else { -14 })
        );
        assert_eq!(kernel.aborts, 1);
        assert_eq!(kernel.commits, usize::from(fail_load == 0));
    }
}
#[test]
fn image_bound_refuses_before_io() {
    for length in [0, MAX_IMAGE_BYTES + 1, u64::MAX] {
        let mut file = File::new(length);
        let mut kernel = Kernel::default();
        assert_eq!(
            staged_image::spawn(&mut file, &mut kernel),
            Err(if length == 0 { -8 } else { -27 })
        );
        assert_eq!(file.reads, 0);
        assert_eq!(kernel.begins, 0);
    }
}

#[test]
fn buffer_allocation_refusal_never_reads_or_begins() {
    let mut file = File::new(CHUNK_BYTES as u64);
    let mut kernel = Kernel::default();
    REFUSE_BUFFER.with(|state| state.set(true));
    let outcome = staged_image::spawn(&mut file, &mut kernel);
    REFUSE_BUFFER.with(|state| state.set(false));
    assert_eq!(outcome, Err(-12));
    assert_eq!(file.reads, 0);
    assert_eq!(kernel.begins, 0);
}
