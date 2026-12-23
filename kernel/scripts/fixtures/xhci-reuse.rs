use std::cell::Cell;
use std::fmt::Write;

mod rules {
    pub const TRB_SET_TR_DEQUEUE: u32 = 16;
    pub const TRB_NORMAL: u32 = 1;
    pub const TRB_IOC: u32 = 1 << 5;
    pub const TRB_ISP: u32 = 1 << 2;
    pub const TRB_BYTES: u64 = 16;
    pub fn control(kind: u32) -> u32 { kind << 10 }
}
mod serial {
    pub struct Serial;
    impl std::fmt::Write for Serial {
        fn write_str(&mut self, _: &str) -> std::fmt::Result { Ok(()) }
    }
}

thread_local! {
    static CLEARED: Cell<u8> = const { Cell::new(0) };
}
fn zero(page: u8) { CLEARED.set(CLEARED.get() | 1 << page); }
fn page(page: u8) -> u64 { u64::from(page + 1) << 12 }

#[derive(Clone, Copy)]
struct Pages {
    endpoint_ring: u8,
    endpoint_buffer: u8,
    endpoint_buffer_1: u8,
    endpoint_buffer_2: u8,
    endpoint_buffer_3: u8,
}
struct Controller { owned: bool, function: u8 }
type XhciError = ();
impl Controller {
    fn ownership_holds(&self) -> Result<(), XhciError> { self.owned.then_some(()).ok_or(()) }
    fn doorbell(&self, slot: u8, dci: u32) {
        assert_eq!((slot, dci), (3, 5));
        assert_eq!(CLEARED.get(), 1 << 1, "interrupt report remained stale at doorbell");
    }
    fn slot_pages(&self, holder: Handle) -> Result<Pages, XhciError> {
        assert_eq!(holder.id(), 3);
        Ok(Pages {
            endpoint_ring: 0, endpoint_buffer: 1, endpoint_buffer_1: 2,
            endpoint_buffer_2: 3, endpoint_buffer_3: 4,
        })
    }
}

#[derive(Clone, Copy)]
struct Handle;
impl Handle { fn id(self) -> u8 { 3 } }
struct Target { handle: Handle }
struct Queue(u8);
impl Queue { fn new() -> Self { Self(0) } }
struct Schedule;
impl Schedule { fn restart(&mut self) {} }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlaybackPhase { Settling, Idle, Closing }
struct IsoOut {
    target: Target, queue: Queue, reinitialized: bool, phase: PlaybackPhase,
    schedule: Schedule, completed: u64, missed: u64, underruns: u64,
}
impl IsoOut {
    fn endpoint(&self) -> u8 { 2 }
    fn closing(&self) -> bool { self.phase == PlaybackPhase::Closing }
    fn settling(&self) -> bool { self.phase == PlaybackPhase::Settling }
    fn report_device_completion(&self, _: u8, boundary: &str) {
        assert_eq!(boundary, "set-tr-dequeue");
    }
    // PREPARE
    // CONFIRM
}

#[test]
fn stop_receipt_only_prepares_dequeue_and_all_dma_writes_wait_for_its_receipt() {
    let mut stream = IsoOut {
        target: Target { handle: Handle }, queue: Queue(8), reinitialized: false,
        phase: PlaybackPhase::Settling, schedule: Schedule, completed: 2, missed: 0,
        underruns: 0,
    };
    let db = stream.reset_dequeue(&Controller { owned: true, function: 0 }).unwrap();
    assert_eq!(db, [0x1001, 0, 0, (16 << 10) | (2 << 16) | (3 << 24)]);
    assert_eq!(CLEARED.get(), 0, "DMA ring cleared before dequeue receipt");
    assert_eq!(stream.queue.0, 8);
    assert_eq!(stream.phase, PlaybackPhase::Settling);
    assert_eq!(stream.dequeue_confirmed(&Controller { owned: false, function: 0 }), Err(()));
    assert_eq!(CLEARED.get(), 0, "ownership loss permitted DMA reuse");
    stream.dequeue_confirmed(&Controller { owned: true, function: 0 }).unwrap();
    assert_eq!(CLEARED.get(), 0b11111);
    assert_eq!(stream.queue.0, 0);
    assert!(stream.reinitialized);
    assert_eq!(stream.phase, PlaybackPhase::Idle);
}


type SlotHandle = Handle;
type SlotPointers = Pages;
struct Producer;
struct Claim { index: usize, cycle: bool, link: Option<bool> }
impl Producer {
    fn claim(&mut self) -> Claim { Claim { index: 0, cycle: true, link: None } }
    fn link_index(&self) -> usize { 127 }
}
fn link_trb(_: u8, _: bool) -> [u32; 4] { unreachable!("first TD does not wrap") }
fn with_cycle(control: u32, cycle: bool) -> u32 { control | u32::from(cycle) }
fn write_trb(ring: u8, index: usize, trb: [u32; 4]) {
    assert_eq!((ring, index, trb[0], trb[2]), (0, 0, 0x2000, 4));
}

// POST_INTERRUPT_IN

#[test]
fn interrupt_report_page_is_initialized_before_repost() {
    let controller = Controller { owned: true, function: 0 };
    let pages = controller.slot_pages(Handle).unwrap();
    assert_eq!(post_interrupt_in(Handle, 5, 4, &mut Producer, pages, &controller), Ok(0x1000));
}
