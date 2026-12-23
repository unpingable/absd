// Run the kernel attachment over RAM, with an injected IRQ callback at
// the same boundary where the guest's out-of-line function opens IF.
#[path = "framebuffer.rs"]
#[allow(dead_code)]
mod framebuffer;

mod mmio {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum MapError {}
    pub enum Cache {
        WriteCombining,
    }

    pub fn map(_: u64, _: u64, _: Cache) -> Result<u64, MapError> {
        unreachable!("the fixture installs RAM instead of an MMIO mapping")
    }
}

mod kernel_lock {
    pub const BSP: u32 = 0;
    pub fn assert_bsp_device_access() {}
    pub fn assert_held(_: u32) {}
}

fn debug_assert_interrupts_disabled() {}

std::thread_local! {
    static IRQ: std::cell::Cell<Option<fn()>> = const { std::cell::Cell::new(None) };
}

fn display_irq_window() {
    // Inject once, after the first batch has cleared the top text row.
    if let Some(irq) = IRQ.take() {
        irq();
    }
}
