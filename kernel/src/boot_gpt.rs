//! Boot-only GPT and installer scratch. A single owner spans all I/O in
//! one operation, including callbacks. Never wait for a nested acquisition.
use absd_kernel::gpt::Scratch;
pub(crate) use absd_kernel::gpt::{Guid, locate_with_scratch as locate};
use core::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroize;

static BUSY: AtomicBool = AtomicBool::new(false);

pub(crate) struct Lease(());

impl Lease {
    pub(crate) fn take() -> Option<Self> {
        BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self(()))
    }

    pub(crate) fn get(&mut self) -> &mut Scratch {
        static mut STORAGE: Scratch = Scratch::EMPTY;
        // SAFETY: only a successful acquisition constructs this non-copyable
        // lease. The borrow ends before drop publishes the storage for reuse.
        unsafe { &mut *core::ptr::addr_of_mut!(STORAGE) }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Clear the I/O buffers, including personalized install bytes, before reuse.
        self.get().buffers.zeroize();
        BUSY.store(false, Ordering::Release);
    }
}
