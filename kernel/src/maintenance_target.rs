//! Device-bound block identities and the one read-only maintenance target.
//!
//! A handle carries the boot generation, target generation, and exact GPT
//! range it was issued for. Resolution never selects a backend from a caller
//! supplied device number or a global current-target switch.

pub use crate::handle::{BlockId, PartitionRange};

impl PartitionRange {
    pub fn new(
        device_sectors: u64,
        first_lba: u64,
        sectors: u64,
        disk_guid: [u8; 16],
        partition_guid: [u8; 16],
    ) -> Result<Self, ResolveError> {
        let end = first_lba
            .checked_add(sectors)
            .ok_or(ResolveError::OutOfRange)?;
        if sectors == 0 || end > device_sectors {
            return Err(ResolveError::OutOfRange);
        }
        Ok(Self {
            device_sectors,
            first_lba,
            sectors,
            disk_guid,
            partition_guid,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishError {
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveError {
    Absent,
    Retired,
    Identity,
    OutOfRange,
}

struct Registered<T> {
    generation: u64,
    range: PartitionRange,
    device: T,
}

pub struct Registry<T> {
    boot_generation: u64,
    ram: Option<T>,
    target: Option<Registered<T>>,
    next_target_generation: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Resolved<'a, T> {
    pub device: &'a T,
    pub absolute_lba: u64,
}

impl<T> Registry<T> {
    pub const fn new(boot_generation: u64) -> Self {
        Self {
            boot_generation,
            ram: None,
            target: None,
            next_target_generation: 1,
        }
    }

    pub const fn ram_id(&self) -> BlockId {
        BlockId::Ram {
            boot_generation: self.boot_generation,
        }
    }

    pub fn publish_ram(&mut self, device: T) -> Result<BlockId, PublishError> {
        if self.ram.is_some() {
            return Err(PublishError::Ambiguous);
        }
        self.ram = Some(device);
        Ok(self.ram_id())
    }

    pub fn publish_target(
        &mut self,
        range: PartitionRange,
        device: T,
    ) -> Result<BlockId, PublishError> {
        if self.target.is_some() {
            return Err(PublishError::Ambiguous);
        }
        let generation = self.next_target_generation;
        self.target = Some(Registered {
            generation,
            range,
            device,
        });
        Ok(BlockId::MaintenanceTarget {
            boot_generation: self.boot_generation,
            target_generation: generation,
            range,
        })
    }

    pub fn retire_target(&mut self) -> Option<T> {
        let retired = self.target.take();
        if retired.is_some() {
            self.next_target_generation = self.next_target_generation.saturating_add(1);
        }
        retired.map(|registered| registered.device)
    }

    pub fn resolve(&self, id: BlockId) -> Result<&T, ResolveError> {
        match id {
            BlockId::Ram { boot_generation } if boot_generation == self.boot_generation => {
                self.ram.as_ref().ok_or(ResolveError::Absent)
            }
            BlockId::MaintenanceTarget {
                boot_generation,
                target_generation,
                range,
            } if boot_generation == self.boot_generation => {
                if let Some(target) = &self.target {
                    if target.generation == target_generation && target.range == range {
                        return Ok(&target.device);
                    }
                    if target_generation < self.next_target_generation {
                        return Err(ResolveError::Retired);
                    }
                    return Err(ResolveError::Identity);
                }
                if target_generation < self.next_target_generation {
                    Err(ResolveError::Retired)
                } else {
                    Err(ResolveError::Absent)
                }
            }
            _ => Err(ResolveError::Identity),
        }
    }

    pub fn resolve_span(
        &self,
        id: BlockId,
        lba: u64,
        sectors: u64,
    ) -> Result<Resolved<'_, T>, ResolveError> {
        if sectors == 0 {
            return Err(ResolveError::OutOfRange);
        }
        let device = self.resolve(id)?;
        let absolute_lba = match id {
            BlockId::Ram { .. } => lba.checked_add(sectors - 1).map(|_| lba),
            BlockId::MaintenanceTarget { range, .. } => {
                let end = lba.checked_add(sectors).ok_or(ResolveError::OutOfRange)?;
                if end > range.sectors {
                    return Err(ResolveError::OutOfRange);
                }
                range.first_lba.checked_add(lba)
            }
        }
        .ok_or(ResolveError::OutOfRange)?;
        Ok(Resolved {
            device,
            absolute_lba,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceIdentity {
    pub boot_generation: u64,
    pub target_generation: u64,
    pub pci_bus: u8,
    pub pci_device: u8,
    pub pci_function: u8,
    pub vendor: u16,
    pub device: u16,
    pub port: u8,
    pub serial: [u8; 20],
    pub serial_len: usize,
    pub model: [u8; 40],
    pub model_len: usize,
    pub device_sectors: u64,
    pub first_lba: u64,
    pub sectors: u64,
    pub disk_guid: [u8; 16],
    pub partition_guid: [u8; 16],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaintenanceInfo {
    pub identity: DeviceIdentity,
    pub target_writes: u64,
    pub target_flushes: u64,
}

impl MaintenanceInfo {
    pub fn encode(&self) -> [u8; 256] {
        fn word(out: &mut [u8], offset: usize, value: u64) {
            out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        let identity = &self.identity;
        let mut out = [0u8; 256];
        for (offset, value) in [
            (0, 1),
            (8, identity.boot_generation),
            (16, identity.target_generation),
            (24, u64::from(identity.pci_bus)),
            (32, u64::from(identity.pci_device)),
            (40, u64::from(identity.pci_function)),
            (48, u64::from(identity.vendor)),
            (56, u64::from(identity.device)),
            (64, u64::from(identity.port)),
            (72, identity.device_sectors),
            (80, identity.first_lba),
            (88, identity.sectors),
            (148, identity.serial_len as u64),
            (192, identity.model_len as u64),
            (200, self.target_writes),
            (208, self.target_flushes),
        ] {
            word(&mut out, offset, value);
        }
        out[96..112].copy_from_slice(&identity.disk_guid);
        out[112..128].copy_from_slice(&identity.partition_guid);
        out[128..148].copy_from_slice(&identity.serial);
        out[152..192].copy_from_slice(&identity.model);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range() -> PartitionRange {
        PartitionRange::new(1_000, 100, 10, [1; 16], [2; 16]).unwrap()
    }

    #[test]
    fn ram_and_target_handles_cannot_alias() {
        let mut registry = Registry::new(9);
        let ram = registry.publish_ram("ram").unwrap();
        let target = registry.publish_target(range(), "target").unwrap();

        assert_eq!(registry.resolve(ram), Ok(&"ram"));
        assert_eq!(registry.resolve(target), Ok(&"target"));
        assert_eq!(
            registry.resolve_span(target, 0, 1).unwrap().absolute_lba,
            100
        );
        let changed = match target {
            BlockId::MaintenanceTarget {
                boot_generation,
                target_generation,
                ..
            } => BlockId::MaintenanceTarget {
                boot_generation,
                target_generation,
                range: PartitionRange::new(1_000, 101, 10, [1; 16], [2; 16]).unwrap(),
            },
            _ => unreachable!(),
        };
        assert_eq!(registry.resolve(changed), Err(ResolveError::Identity));
    }

    #[test]
    fn copied_target_generation_refuses_after_retirement() {
        let mut registry = Registry::new(9);
        registry.publish_ram("ram").unwrap();
        let target = registry.publish_target(range(), "target").unwrap();
        let copied = target;

        assert_eq!(registry.retire_target(), Some("target"));
        assert_eq!(registry.resolve(target), Err(ResolveError::Retired));
        assert_eq!(registry.resolve(copied), Err(ResolveError::Retired));
        assert_eq!(registry.resolve(registry.ram_id()), Ok(&"ram"));
    }

    #[test]
    fn partition_overflow_reads_refuse_before_resolution() {
        let mut registry = Registry::new(9);
        let target = registry.publish_target(range(), "target").unwrap();

        assert_eq!(
            registry.resolve_span(target, 9, 2),
            Err(ResolveError::OutOfRange)
        );
        assert_eq!(
            registry.resolve_span(target, u64::MAX, 2),
            Err(ResolveError::OutOfRange)
        );
        assert_eq!(
            registry.resolve_span(target, 0, 0),
            Err(ResolveError::OutOfRange)
        );
    }

    #[test]
    fn ambiguous_target_leaves_ram_and_original_target_usable() {
        let mut registry = Registry::new(9);
        registry.publish_ram("ram").unwrap();
        let target = registry.publish_target(range(), "target").unwrap();

        assert_eq!(
            registry.publish_target(range(), "other"),
            Err(PublishError::Ambiguous)
        );
        assert_eq!(registry.resolve(registry.ram_id()), Ok(&"ram"));
        assert_eq!(registry.resolve(target), Ok(&"target"));
    }

    #[test]
    fn missing_target_leaves_ram_usable() {
        let mut registry = Registry::new(9);
        registry.publish_ram("ram").unwrap();
        let missing = BlockId::MaintenanceTarget {
            boot_generation: 9,
            target_generation: 1,
            range: range(),
        };

        assert_eq!(registry.resolve(missing), Err(ResolveError::Absent));
        assert_eq!(registry.resolve(registry.ram_id()), Ok(&"ram"));
    }

    #[test]
    fn maintenance_identity_has_a_versioned_bounded_encoding() {
        let info = MaintenanceInfo {
            identity: DeviceIdentity {
                boot_generation: 1,
                target_generation: 1,
                pci_bus: 5,
                pci_device: 0,
                pci_function: 1,
                vendor: 0x8086,
                device: 0x2922,
                port: 0,
                serial: [7; 20],
                serial_len: 20,
                model: [8; 40],
                model_len: 40,
                device_sectors: 32_768,
                first_lba: 4096,
                sectors: 16_384,
                disk_guid: [3; 16],
                partition_guid: [4; 16],
            },
            target_writes: 0,
            target_flushes: 0,
        };
        let bytes = info.encode();
        let word =
            |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        assert_eq!(bytes.len(), 256);
        assert_eq!(word(0), 1);
        assert_eq!(word(8), 1);
        assert_eq!(word(16), 1);
        assert_eq!(word(24), 5);
        assert_eq!(word(32), 0);
        assert_eq!(word(40), 1);
        assert_eq!(word(48), 0x8086);
        assert_eq!(word(56), 0x2922);
        assert_eq!(word(64), 0);
        assert_eq!(word(72), 32_768);
        assert_eq!(word(80), 4096);
        assert_eq!(word(88), 16_384);
        assert_eq!(&bytes[96..112], &[3; 16]);
        assert_eq!(&bytes[112..128], &[4; 16]);
        assert_eq!(&bytes[128..148], &[7; 20]);
        assert_eq!(u32::from_le_bytes(bytes[148..152].try_into().unwrap()), 20);
        assert_eq!(&bytes[152..192], &[8; 40]);
        assert_eq!(u32::from_le_bytes(bytes[192..196].try_into().unwrap()), 40);
        assert_eq!(word(200), 0);
        assert_eq!(word(208), 0);
        assert!(bytes[216..].iter().all(|byte| *byte == 0));
    }
}
