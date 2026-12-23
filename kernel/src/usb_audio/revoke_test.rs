// Exercise the real PCM class and packetizer with the xHCI boundary substituted.
use absd_kernel::{pci_selection::Function, pcm_output, xhci_slots::Handle};

#[allow(dead_code)]
#[path = "../usb_pcm.rs"]
mod usb_pcm;

fn debug_assert_interrupts_disabled() {}

mod kernel_lock {
    pub const BSP: usize = 0;
    pub fn assert_bsp_device_access() {}
    pub fn assert_held(_: usize) {}
}

mod serial {
    pub struct Serial;

    impl core::fmt::Write for Serial {
        fn write_str(&mut self, _: &str) -> core::fmt::Result {
            Ok(())
        }
    }
}

mod xhci {
    use super::{Function, Handle};
    use absd_kernel::{
        xhci_iso::{Completion, Endpoint, PACKET_BYTES, Queue},
        xhci_ring::{Event, TRB_BYTES},
    };
    use std::{sync::Mutex, vec::Vec};

    pub const BDF: Function = Function {
        bus: 0,
        device: 8,
        function: 0,
    };

    #[allow(dead_code)]
    pub struct IsoSelection {
        pub endpoint: Endpoint,
        pub set_configuration: u64,
        pub set_interface: u64,
        pub set_sampling_frequency: Option<(u64, [u8; 3])>,
    }

    pub struct Status {
        pub controller: Function,
        pub handle: Handle,
        pub room: usize,
    }

    pub struct Transport {
        pub handle: Handle,
        pub fenced: bool,
        pub published: Vec<Vec<u8>>,
        pub queue: Queue,
    }

    impl Transport {
        fn event(&mut self, index: u64, code: u8, retiring: bool) -> Completion {
            const RING: u64 = 0x2000;
            self.queue
                .complete(
                    Event::Transfer {
                        slot: self.handle.id(),
                        endpoint: 2,
                        trb: RING + index * TRB_BYTES,
                        code,
                        residual: 0,
                        event_data: false,
                    },
                    RING,
                    self.handle.id(),
                    2,
                    retiring,
                )
                .unwrap()
        }

        pub fn drain(&mut self) {
            assert_eq!(self.event(0, 1, false), Completion::Delivered(1));
            assert_eq!(self.event(1, 14, false), Completion::Underrun);
            assert_eq!(self.queue.pending(), 0);
        }

        pub fn settle(&mut self, code: u8) {
            assert!(self.fenced);
            assert_eq!(self.event(1, code, true), Completion::Stopped);
            assert_eq!(self.queue.pending(), 0);
            // Substitute the successful Stop Endpoint and Set TR Dequeue
            // command receipts. Only then does a new holder get a fresh ring.
            self.queue = Queue::new();
            self.fenced = false;
        }
    }

    pub static TRANSPORT: Mutex<Option<Transport>> = Mutex::new(None);

    pub fn iso_out_status() -> Option<Status> {
        let transport = TRANSPORT.lock().unwrap();
        let transport = transport.as_ref()?;
        (!transport.fenced).then_some(Status {
            controller: BDF,
            handle: transport.handle,
            room: transport.queue.room(),
        })
    }

    pub fn submit_iso_out(handle: Handle, bytes: &[u8]) -> Result<usize, ()> {
        let mut transport = TRANSPORT.lock().unwrap();
        let transport = transport.as_mut().unwrap();
        if transport.fenced || transport.handle != handle {
            return Err(());
        }
        let count = bytes.len() / PACKET_BYTES;
        for index in 0..count {
            transport.queue.push(index + 1 == count).unwrap();
        }
        transport.published.push(bytes.to_vec());
        Ok(count)
    }

    pub fn close_iso_out(handle: Handle) -> Result<(), ()> {
        let mut transport = TRANSPORT.lock().unwrap();
        let transport = transport.as_mut().unwrap();
        if transport.handle != handle {
            return Err(());
        }
        transport.fenced = true;
        Ok(())
    }
}

// The real class owns one static playback instance. Serialize tests and
// reserve two increasing writer generations per case.
static NEXT_GENERATION: std::sync::Mutex<u64> = std::sync::Mutex::new(7);

fn install_output() -> pcm_output::Output {
    let handle = absd_kernel::xhci_slots::Table::new(4).claim(2).unwrap();
    *xhci::TRANSPORT.lock().unwrap() = Some(xhci::Transport {
        handle,
        fenced: false,
        published: Default::default(),
        queue: Default::default(),
    });
    let output = pcm_output::Output::new();
    output
        .install(None, None, Some((xhci::BDF, &usb_pcm::BACKEND)))
        .unwrap();
    output
}

#[test]
fn drained_revoke_fences_old_holder_and_new_holder_plays_after_settlement() {
    let mut next = NEXT_GENERATION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let old = *next;
    let new = old + 1;
    *next += 2;
    let output = install_output();

    // Leave a single old-generation frame in the class packetizer.
    output.submit_foreground(old, &[0x11; 196]).unwrap();
    xhci::TRANSPORT.lock().unwrap().as_mut().unwrap().drain();
    output.retire_foreground(old, true);
    assert_eq!(
        output.submit_foreground(old, &[0x22; 192]),
        Err(pcm_output::Error::Retired)
    );
    assert!(output.submit_foreground(new, &[0x33; 192]).is_err());
    {
        let mut transport = xhci::TRANSPORT.lock().unwrap();
        let transport = transport.as_mut().unwrap();
        assert_eq!(transport.published, [vec![0x11; 192]]);
        transport.settle(26);
    }

    assert_eq!(output.ready(), Ok(()));
    assert_eq!(
        output.submit_foreground(old, &[0x22; 192]),
        Err(pcm_output::Error::Retired)
    );
    output.submit_foreground(new, &[0x44; 188]).unwrap();
    assert_eq!(
        xhci::TRANSPORT
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .published
            .len(),
        1
    );
    output.submit_foreground(new, &[0x44; 4]).unwrap();
    assert_eq!(
        xhci::TRANSPORT.lock().unwrap().as_ref().unwrap().published,
        [vec![0x11; 192], vec![0x44; 192]],
    );
    output.retire_foreground(new, false);
}

#[test]
fn drained_lease_end_settles_after_stopped_length_invalid() {
    let mut next = NEXT_GENERATION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let old = *next;
    *next += 2;
    let output = install_output();
    output.submit_foreground(old, &[0x11; 192]).unwrap();
    xhci::TRANSPORT.lock().unwrap().as_mut().unwrap().drain();
    output.retire_foreground(old, false);
    assert!(output.ready().is_err());
    xhci::TRANSPORT.lock().unwrap().as_mut().unwrap().settle(27);
    assert_eq!(output.ready(), Ok(()));
}
