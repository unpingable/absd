//! Run the production accounting syscall against an owned process table,
//! escrow table and one mapped userspace page. Only machine globals are stubbed.
use crate::{
    fsd_escrow::{End, EscrowTable},
    handle::HandleError,
    memory::{ENTRY_PRESENT, ENTRY_USER, ENTRY_WRITABLE},
    observation::BYTES,
    process::ProcessTable,
};
use absd_abi::status as abi;
use std::cell::Cell;

#[allow(dead_code)]
#[path = "../syscalls/status.rs"]
mod status;

thread_local! {
    static TABLE: Cell<*mut ProcessTable> = const { Cell::new(core::ptr::null_mut()) };
    static ESCROW: Cell<*const EscrowTable<End>> = const { Cell::new(core::ptr::null()) };
}

unsafe fn table() -> &'static mut ProcessTable {
    let table = TABLE.get();
    assert!(!table.is_null());
    // SAFETY: read_exact installs its exclusive borrow for this synchronous call.
    unsafe { &mut *table }
}

mod fsd_escrow {
    pub(super) unsafe fn state() -> *const super::EscrowTable<super::End> {
        let escrow = super::ESCROW.get();
        assert!(!escrow.is_null());
        escrow
    }
}

#[cfg(feature = "udev-experiment")]
mod udev {
    pub(super) fn accounting_consumer() -> Option<(u64, crate::accounting::Consumer, u64)> {
        None
    }
}

mod kernel_lock {
    pub(super) fn assert_current_owner() {
        assert!(!super::TABLE.get().is_null());
    }
}

mod vm {
    use crate::memory::FrameAllocator;

    pub(super) unsafe fn frames() -> &'static FrameAllocator {
        static EMPTY: FrameAllocator = FrameAllocator::new();
        &EMPTY
    }
}

fn now() -> u64 {
    42
}

pub(super) const BOOT: [u8; 16] = [7; 16];

fn boot_identity() -> Option<[u8; 16]> {
    Some(BOOT)
}

struct Stats {
    pointer_refusals: u64,
}

unsafe fn stats() -> &'static mut Stats {
    panic!("valid fixture pages must pass pointer preflight");
}

unsafe fn handle_error(error: HandleError) -> i64 {
    panic!("fixture account-local read refused: {error:?}");
}

pub(super) const STRIDE: usize = BYTES + abi::ACCOUNTING_V3_EXTENSION_BYTES;

pub(super) fn read_exact(
    table: &mut ProcessTable,
    escrow: &EscrowTable<End>,
    caller: usize,
    incarnation: u64,
) -> std::vec::Vec<[u8; STRIDE]> {
    // The included status source uses one static ordering scratch area.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _lock = LOCK.lock().unwrap();
    #[repr(align(4096))]
    struct Page([u64; 512]);
    const PERMISSIONS: u64 = ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_USER;
    const USER: u64 = 4096;
    let mut pages = std::boxed::Box::new(core::array::from_fn::<_, 5, _>(|_| Page([0; 512])));
    for (index, entry) in [0, 0, 0, 1].into_iter().enumerate() {
        pages[index].0[entry] = pages[index + 1].0.as_mut_ptr() as u64 | PERMISSIONS;
    }
    let old_root = table.entries[caller].address_space.root;
    table.entries[caller].address_space.root = pages[0].0.as_mut_ptr() as u64;
    let [boot_lo, boot_hi] =
        core::array::from_fn(|n| u64::from_le_bytes(BOOT[n * 8..n * 8 + 8].try_into().unwrap()));
    pages[4].0[..4].copy_from_slice(&[abi::ACCOUNTING_V3, incarnation, boot_lo, boot_hi]);
    TABLE.set(table);
    ESCROW.set(escrow);
    // SAFETY: the process and lease tables and the five aligned pages stay
    // exclusively owned by this fixture for the whole call. USER maps to
    // pages[4], with the same range/permission checks as a guest read.
    let result = unsafe { status::read_accounting_v2(caller, 0, USER, 4096) };
    TABLE.set(core::ptr::null_mut());
    ESCROW.set(core::ptr::null());
    table.entries[caller].address_space.root = old_root;
    assert!(result >= STRIDE as i64, "v3 syscall returned {result}");
    let len = usize::try_from(result).unwrap();
    assert_eq!(len % STRIDE, 0);
    let words_per_row = STRIDE / 8;
    pages[4].0[..len / 8]
        .chunks_exact(words_per_row)
        .map(|row| core::array::from_fn(|byte| row[byte / 8].to_le_bytes()[byte % 8]))
        .collect()
}
