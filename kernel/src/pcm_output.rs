//! Boot routing for the single foreground PCM capability.
use crate::pci_selection::Function;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Absent,
    Unsupported,
    Device,
    Timeout,
    Full,
    Invalid,
    Retired,
}

pub struct Backend {
    pub init: fn(Function) -> Result<(), Error>,
    pub ready: fn() -> Result<(), Error>,
    pub underruns: fn() -> Option<u64>,
    pub submit_foreground: fn(u64, &[u8]) -> Result<(), Error>,
    pub retire_foreground: fn(u64, bool),
}

static ABSENT: Backend = Backend {
    init: |_| Err(Error::Absent),
    ready: || Err(Error::Absent),
    underruns: || None,
    submit_foreground: |_, _| Err(Error::Absent),
    retire_foreground: |_, _| {},
};

static FAILED: Backend = Backend {
    init: |_| Err(Error::Device),
    ready: || Err(Error::Device),
    underruns: || None,
    submit_foreground: |_, _| Err(Error::Device),
    retire_foreground: |_, _| {},
};

pub struct Output {
    backend: AtomicPtr<Backend>,
}

impl Output {
    pub const fn new() -> Self {
        Self {
            backend: AtomicPtr::new(ptr::null_mut()),
        }
    }

    // Called once by the BSP before user processes can access this output.
    pub fn install(
        &self,
        virtio: Option<(Function, &'static Backend)>,
        hda: Option<(Function, &'static Backend)>,
        usb: Option<(Function, &'static Backend)>,
    ) -> Result<(), Error> {
        self.backend
            .compare_exchange(
                ptr::null_mut(),
                ptr::from_ref(&ABSENT).cast_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| Error::Device)?;
        let (backend, result) = match usb.or(hda).or(virtio) {
            Some((at, backend)) => {
                let result = (backend.init)(at);
                (if result.is_ok() { backend } else { &FAILED }, result)
            }
            None => (&ABSENT, Err(Error::Absent)),
        };
        self.backend
            .store(ptr::from_ref(backend).cast_mut(), Ordering::Release);
        result
    }

    fn backend(&self) -> &'static Backend {
        let backend = self.backend.load(Ordering::Acquire);
        // Every published pointer came from a static immutable descriptor.
        unsafe { backend.as_ref() }.unwrap_or(&ABSENT)
    }

    pub fn ready(&self) -> Result<(), Error> {
        (self.backend().ready)()
    }

    pub fn underruns(&self) -> Option<u64> {
        (self.backend().underruns)()
    }

    pub fn submit_foreground(&self, generation: u64, bytes: &[u8]) -> Result<(), Error> {
        (self.backend().submit_foreground)(generation, bytes)
    }

    pub fn retire_foreground(&self, generation: u64, forced: bool) {
        (self.backend().retire_foreground)(generation, forced)
    }
}

impl Default for Output {
    fn default() -> Self {
        Self::new()
    }
}

/// Monotonic because all foreground generations come from the display
/// allocator. Record the fence before starting any device settlement.
pub struct Retirement {
    retired_through: u64,
}

impl Retirement {
    pub const fn new() -> Self {
        Self { retired_through: 0 }
    }

    pub fn retire(&mut self, generation: u64) {
        self.retired_through = self.retired_through.max(generation);
    }

    pub fn check(&self, generation: u64) -> Result<(), Error> {
        if generation <= self.retired_through {
            Err(Error::Retired)
        } else {
            Ok(())
        }
    }
}

pub static FOREGROUND: Output = Output::new();

impl Default for Retirement {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU64;

    const VIRTIO_BDF: Function = Function {
        bus: 0,
        device: 2,
        function: 0,
    };
    const HDA_BDF: Function = Function {
        bus: 0,
        device: 4,
        function: 0,
    };

    #[test]
    fn retired_generation_cannot_restart_on_an_idle_driver() {
        let mut fence = Retirement::new();
        assert_eq!(fence.check(7), Ok(()));
        fence.retire(7);
        assert_eq!(fence.check(7), Err(Error::Retired));
        fence.retire(5);
        assert_eq!(fence.check(6), Err(Error::Retired));
        assert_eq!(fence.check(8), Ok(()));
    }

    #[test]
    fn admitted_hda_owns_all_effects_and_selection_cannot_be_replaced() {
        static RETIRED: AtomicU64 = AtomicU64::new(0);
        static HDA: Backend = Backend {
            init: |at| {
                assert_eq!(at, HDA_BDF);
                Ok(())
            },
            ready: || Ok(()),
            underruns: || Some(7),
            submit_foreground: |generation, bytes| {
                assert_eq!((generation, bytes), (42, &[1, 2, 3, 4][..]));
                Ok(())
            },
            retire_foreground: |generation, forced| {
                assert!(forced);
                RETIRED.store(generation, Ordering::Relaxed);
            },
        };
        static VIRTIO: Backend = Backend {
            init: |_| panic!("unselected VirtIO was initialized"),
            ready: || panic!("unselected VirtIO received readiness"),
            underruns: || panic!("unselected VirtIO received an underrun query"),
            submit_foreground: |_, _| panic!("unselected VirtIO received submission"),
            retire_foreground: |_, _| panic!("unselected VirtIO received retirement"),
        };
        let output = Output::new();
        assert_eq!(output.ready(), Err(Error::Absent));
        assert_eq!(output.underruns(), None);
        assert_eq!(
            output.install(Some((VIRTIO_BDF, &VIRTIO)), Some((HDA_BDF, &HDA)), None),
            Ok(())
        );
        assert_eq!(
            output.install(Some((VIRTIO_BDF, &VIRTIO)), None, None),
            Err(Error::Device)
        );
        assert_eq!(output.ready(), Ok(()));
        assert_eq!(output.underruns(), Some(7));
        assert_eq!(output.submit_foreground(42, &[1, 2, 3, 4]), Ok(()));
        output.retire_foreground(42, true);
        assert_eq!(RETIRED.load(Ordering::Relaxed), 42);
    }

    #[test]
    fn failed_hda_does_not_fall_back_to_virtio() {
        static HDA: Backend = Backend {
            init: |_| Err(Error::Timeout),
            ..ABSENT
        };
        static VIRTIO: Backend = Backend {
            init: |_| panic!("failed HDA triggered fallback"),
            ..ABSENT
        };
        let output = Output::new();
        assert_eq!(
            output.install(Some((VIRTIO_BDF, &VIRTIO)), Some((HDA_BDF, &HDA)), None),
            Err(Error::Timeout)
        );
        assert_eq!(output.ready(), Err(Error::Device));
        assert_eq!(output.submit_foreground(1, &[0; 4]), Err(Error::Device));
    }
    #[test]
    fn selected_usb_failure_keeps_other_outputs_uninitialized() {
        static USB: Backend = Backend {
            init: |at| {
                assert_eq!(at, USB_BDF);
                Err(Error::Timeout)
            },
            ..ABSENT
        };
        static UNSELECTED: Backend = Backend {
            init: |_| panic!("USB selection initialized another output"),
            ..ABSENT
        };
        const USB_BDF: Function = Function {
            bus: 0,
            device: 8,
            function: 0,
        };
        let output = Output::new();
        assert_eq!(
            output.install(
                Some((VIRTIO_BDF, &UNSELECTED)),
                Some((HDA_BDF, &UNSELECTED)),
                Some((USB_BDF, &USB))
            ),
            Err(Error::Timeout)
        );
        assert_eq!(output.ready(), Err(Error::Device));
    }
}
