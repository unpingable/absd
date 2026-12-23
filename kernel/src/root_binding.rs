//! Installed identity, independent of PCI placement and of this boot's DMA set.
//! The operator owns the boot entry. This guards selection, not authenticity.
use crate::{
    gpt::{Guid, SECTOR_BYTES},
    native_installer::{ABSD_END, ABSD_FIRST, Device},
    storage_fence::{self, Backend, Declaration, Fence},
};
use sha2_10::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    disk: Guid,
    digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Root {
    pub guid: Guid,
    pub binding: Option<Binding>,
}

impl Binding {
    pub fn parse(word: &[u8]) -> Option<Self> {
        if word.len() != 104 {
            return None;
        }
        let disk = Guid::parse(&word[3..39])?;
        let mut digest = [0; 32];
        for (bytes, hex) in digest
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(word[40..].as_chunks::<8>().0)
        {
            bytes.copy_from_slice(&crate::native_installer::hex32(hex)?.to_be_bytes());
        }
        let binding = Self { disk, digest };
        (disk != Guid::ZERO && digest != [0; 32] && word == binding.text()).then_some(binding)
    }

    // Both drivers admit only 512-byte logical sectors without metadata.
    // The route adapter stores transport at byte 3 and LE NSID at bytes 4..8.
    pub fn encode(disk: Guid, root: Guid, device: &Device<'_>) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"ABSD-root-v1\0");
        hash.update(disk.0);
        hash.update(root.0);
        hash.update(ABSD_FIRST.to_le_bytes());
        hash.update((ABSD_END - ABSD_FIRST).to_le_bytes());
        hash.update([device.route[3]]);
        for field in [device.serial, device.model] {
            hash.update([field.len() as u8]);
            hash.update(field);
        }
        hash.update(device.sectors.to_le_bytes());
        hash.update((SECTOR_BYTES as u32).to_le_bytes());
        if device.route[3] == 1 {
            hash.update(&device.route[4..]);
        }
        Self {
            disk,
            digest: hash.finalize().into(),
        }
    }

    pub fn text(self) -> [u8; 104] {
        let mut word = [b'.'; 104];
        word[..3].copy_from_slice(b"v1.");
        word[3..39].copy_from_slice(&self.disk.text());
        for (dst, byte) in word[40..]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(self.digest)
        {
            const HEX: &[u8] = b"0123456789abcdef";
            dst[0] = HEX[usize::from(byte >> 4)];
            dst[1] = HEX[usize::from(byte & 15)];
        }
        word
    }
}

#[test]
fn installed_binding_vector() {
    let device = Device {
        route: [9, 8, 0, 1, 7, 0, 0, 0],
        serial: b"A B",
        model: b"Disk",
        sectors: 8_000_000,
        writable: true,
        unique: true,
    };
    let disk = Guid(core::array::from_fn(|i| i as u8));
    let root = Guid(core::array::from_fn(|i| i as u8 + 16));
    assert_eq!(
        &Binding::encode(disk, root, &device).text()[40..],
        b"f9173aa888921022f0cd0e39821d81b9a1fffb0434a39958892f54910defd56c"
    );
}

#[derive(Clone, Copy)]
pub struct Request {
    pub root: Root,
    pub cycles_per_ms: Option<u64>,
}

#[derive(Clone, Copy)]
pub struct Inspected {
    pub request: Request,
    pub partition: crate::gpt::Partition,
}

impl Request {
    /// A readable duplicate counts even if it cannot prove device identity.
    pub fn unique_root(matches: usize) -> bool {
        matches == 1
    }
}

impl Root {
    // Before the NVMe queues exist the GUID and extent inputs are only
    // expectations. This comparison alone cannot establish a partition.
    pub fn check_device(self, device: &Device<'_>) -> Result<(), &'static str> {
        let expected = self.binding.ok_or("binding-absent")?;
        if device.serial.is_empty() {
            return Err("serial-absent");
        }
        if Binding::encode(expected.disk, self.guid, device) != expected {
            return Err("binding-mismatch");
        }
        Ok(())
    }
}

impl Inspected {
    /// Selection must be stable even for an ordinary boot. A stable
    /// replacement with stale install data keeps generic publication.
    pub fn publication(
        self,
        device: &Device<'_>,
        found: crate::gpt::Partition,
        provisional: Fence,
    ) -> Option<(Fence, Option<&'static str>)> {
        self.publication_for_boot(device, found, provisional, false)
    }

    pub fn publication_for_boot(
        self,
        device: &Device<'_>,
        found: crate::gpt::Partition,
        provisional: Fence,
        rescue_media: bool,
    ) -> Option<(Fence, Option<&'static str>)> {
        if self.partition != found
            || found.guid != self.request.root.guid
            || !device.writable
            || !device.unique
        {
            return None;
        }
        let nvme = device.route[3] == 1;
        let reason = match self.check(device) {
            Err(reason) => reason,
            Ok(()) => match provisional {
                Fence::LocalAhci if !nvme => return Some((provisional, None)),
                Fence::LocalNvme if nvme => return Some((provisional, None)),
                Fence::NotEstablished(_) => "reset-not-established",
                _ => return None,
            },
        };
        // A rescue medium is separate from its target. Never let a
        // stale target or an unproven reset downgrade to ordinary boot.
        if rescue_media {
            return None;
        }
        let kind = if nvme { Backend::Nvme } else { Backend::Ahci };
        Some((
            storage_fence::classify(kind, true, Declaration::None, nvme),
            Some(reason),
        ))
    }

    pub fn check(self, device: &Device<'_>) -> Result<(), &'static str> {
        let root = self.request.root;
        root.check_device(device)?;
        let part = self.partition;
        if part.guid != root.guid
            || Some(part.disk_guid) != root.binding.map(|b| b.disk)
            || part.first_lba != ABSD_FIRST
            || part.sectors != ABSD_END - ABSD_FIRST
        {
            return Err("binding-mismatch");
        }
        Ok(())
    }
}

/// Inventory is unique per boot. Copies of a choice share the same one-way
/// transition, including when the first attempt failed halfway through.
#[derive(Default)]
pub struct Activation(core::sync::atomic::AtomicBool);

impl Activation {
    pub const fn new() -> Self {
        Self(core::sync::atomic::AtomicBool::new(false))
    }

    pub fn take(&self) -> bool {
        !self.0.swap(true, core::sync::atomic::Ordering::AcqRel)
    }
}

#[test]
fn stale_choice_cannot_reactivate() {
    let activation = Activation::new();
    let copy = &activation;
    assert!(activation.take());
    assert!(!copy.take());
}

#[test]
fn duplicate_guid_and_missing_recovery_evidence() {
    assert!(!Request::unique_root(2));
    assert!(!Request::unique_root(0));
    assert!(Request::unique_root(1));
    let mut d = Device {
        route: [0; 8],
        serial: b"disk",
        model: b"model",
        sectors: 8_000_000,
        writable: true,
        unique: true,
    };
    let partition = crate::gpt::Partition {
        guid: Guid([1; 16]),
        disk_guid: Guid([2; 16]),
        first_lba: ABSD_FIRST,
        sectors: ABSD_END - ABSD_FIRST,
        index: 1,
    };
    let mut choice = Inspected {
        partition,
        request: Request {
            root: Root {
                guid: partition.guid,
                binding: Some(Binding::encode(partition.disk_guid, partition.guid, &d)),
            },
            cycles_per_ms: None,
        },
    };
    let plain = storage_fence::installed_fence(false, || panic!("no reset"));
    assert_eq!(
        choice.publication(&d, partition, plain),
        Some((plain, Some("reset-not-established")))
    );
    assert!(
        choice
            .publication(&d, partition, Fence::LocalNvme)
            .is_none()
    );
    assert!(
        choice
            .publication_for_boot(&d, partition, plain, true)
            .is_none()
    );
    assert_eq!(
        choice.publication_for_boot(&d, partition, Fence::LocalAhci, true),
        Some((Fence::LocalAhci, None))
    );
    let mut changed = partition;
    changed.disk_guid = Guid([3; 16]);
    assert!(
        choice
            .publication_for_boot(&d, changed, Fence::LocalAhci, true)
            .is_none()
    );
    d.route[4] = 5;
    assert!(choice.check(&d).is_ok(), "SATA port is not identity");
    d.route[3] = 1;
    assert_eq!(choice.check(&d), Err("binding-mismatch"));
    assert!(
        choice
            .publication_for_boot(&d, partition, Fence::LocalNvme, true)
            .is_none()
    );
    choice.request.root.binding = Some(Binding::encode(partition.disk_guid, partition.guid, &d));
    assert_eq!(
        choice.publication_for_boot(&d, partition, Fence::LocalNvme, true),
        Some((Fence::LocalNvme, None))
    );
    choice.request.root.binding = None;
    assert!(
        choice
            .publication_for_boot(&d, partition, Fence::LocalNvme, true)
            .is_none()
    );
    let (f, why) = choice.publication(&d, partition, Fence::LocalNvme).unwrap();
    assert_eq!((f.word(), why), (0, Some("binding-absent")));
    d.writable = false;
    assert!(choice.publication(&d, partition, plain).is_none());
}
