// Test-only instruction facade for a copied, checksum-verified getrandom crate.
// Never linked into an ABSD binary. The actual upstream retry/fill code remains.
use core::sync::atomic::{AtomicUsize, Ordering};
pub use core::arch::x86_64::CpuidResult;
static MODE: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static WORDS: AtomicUsize = AtomicUsize::new(0);
pub fn configure(mode: usize) { MODE.store(mode, Ordering::Relaxed); }
pub fn calls() -> usize { CALLS.load(Ordering::Relaxed) }
pub fn __cpuid(leaf: u32) -> CpuidResult {
    if leaf == 0 {
        CpuidResult { eax: 1, ebx: u32::from_le_bytes(*b"Genu"), edx: u32::from_le_bytes(*b"ineI"), ecx: u32::from_le_bytes(*b"ntel") }
    } else {
        CpuidResult { eax: 0, ebx: 0, edx: 0, ecx: if MODE.load(Ordering::Relaxed) == 1 { 0 } else { 1 << 30 } }
    }
}
pub unsafe fn _rdrand64_step(out: &mut u64) -> i32 {
    let n = CALLS.fetch_add(1, Ordering::Relaxed) + 1;
    let mode = MODE.load(Ordering::Relaxed);
    assert_ne!(mode, 1, "instruction executed despite absent CPU feature");
    if n <= 8 { *out = n as u64; return 1; } // Upstream initialization self-test.
    if (mode == 2 && n == 9) || mode == 3 || (mode == 4 && n >= 10) { return 0; }
    let word = WORDS.fetch_add(1, Ordering::Relaxed) + 1;
    *out = if mode == 5 { 0 } else { u64::from_ne_bytes([word as u8 * 0x11; 8]) };
    1
}
