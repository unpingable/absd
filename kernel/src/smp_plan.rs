//! Which processors an SMP boot starts, from the MADT as found, and the
//! logical-CPU-index to xAPIC-ID table every addressing site reads
//! (docs/modern-smp/MADT-AS-FOUND.md).
//!
//! The kernel addresses processors in xAPIC mode only. A processor is
//! startable when the MADT lists it enabled, as a Local APIC (type 0)
//! entry, with an ID below 255. Disabled and online-capable entries are
//! placeholders: counted, never started. Enabled processors that appear
//! only as Local x2APIC entries, or with ID 255, are counted as skipped.
//!
//! The plan is exact: `requested` processors or a refusal. Index 0 is the
//! BSP, whatever its APIC ID; the others are the lowest startable APIC IDs
//! in ascending order. For a table that lists exactly IDs `0..requested`
//! with the BSP at 0 this is the identity map the kernel always assumed.

use crate::acpi::{Cpu, CpuKind};
use core::sync::atomic::{AtomicU8, Ordering};

/// The run queue must be able to represent every selected CPU.
pub const MAX_PLAN: usize = crate::run_queue::MAX_CPUS;

/// xAPIC destination 255 is broadcast, never a processor.
const BROADCAST: u32 = 255;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Census {
    /// Processor entries, a type 0 and type 9 pair counted once.
    pub found: usize,
    pub enabled: usize,
    /// Not enabled, online capable (hot-add placeholders).
    pub online_capable: usize,
    pub disabled: usize,
    /// Enabled, type 0, APIC ID below 255.
    pub startable: usize,
    /// Enabled but not addressable in xAPIC mode.
    pub skipped_x2apic: usize,
}

fn startable(cpu: &Cpu) -> bool {
    cpu.enabled() && cpu.kind == CpuKind::Xapic && cpu.apic < BROADCAST
}

pub fn census(cpus: &[Cpu]) -> Census {
    let mut census = Census {
        found: cpus.len(),
        ..Census::default()
    };
    for cpu in cpus {
        if !cpu.enabled() {
            if cpu.online_capable() {
                census.online_capable += 1;
            } else {
                census.disabled += 1;
            }
            continue;
        }
        census.enabled += 1;
        if startable(cpu) {
            census.startable += 1;
        } else {
            census.skipped_x2apic += 1;
        }
    }
    census
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// `requested` is below 2 or above the maximum.
    Request,
    /// The running processor is not an enabled entry of the table.
    BspAbsent,
    /// The running processor is listed only as x2APIC or with ID 255.
    BspNotXapic,
    /// Two startable entries carry one APIC ID.
    Duplicate,
    /// Fewer startable processors than requested.
    TooFew,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    pub census: Census,
    count: usize,
    apic: [u8; MAX_PLAN],
}

impl Plan {
    /// xAPIC IDs by logical CPU index; index 0 is the BSP.
    pub fn apic(&self) -> &[u8] {
        &self.apic[..self.count]
    }
    /// Startable processors the plan leaves alone.
    pub fn unstarted(&self) -> usize {
        self.census.startable - self.count
    }
}

/// Selects exactly `requested` processors, the BSP (`bsp`, its own APIC ID)
/// first. `max` is the kernel's processor limit.
pub fn plan(cpus: &[Cpu], bsp: u32, requested: usize, max: usize) -> Result<Plan, Refusal> {
    if !(2..=max.min(MAX_PLAN)).contains(&requested) {
        return Err(Refusal::Request);
    }
    let census = census(cpus);
    let ids = || cpus.iter().filter(|cpu| startable(cpu)).map(|cpu| cpu.apic);
    if !ids().any(|id| id == bsp) {
        return Err(if cpus.iter().any(|cpu| cpu.enabled() && cpu.apic == bsp) {
            Refusal::BspNotXapic
        } else {
            Refusal::BspAbsent
        });
    }
    if ids()
        .enumerate()
        .any(|(index, id)| ids().take(index).any(|earlier| earlier == id))
    {
        return Err(Refusal::Duplicate);
    }
    if census.startable < requested {
        return Err(Refusal::TooFew);
    }
    let mut apic = [0u8; MAX_PLAN];
    apic[0] = bsp as u8;
    let mut last = None;
    for slot in apic[1..requested].iter_mut() {
        let next = ids()
            .filter(|&id| id != bsp && last.is_none_or(|last| id > last))
            .min()
            .ok_or(Refusal::TooFew)?;
        *slot = next as u8;
        last = Some(next);
    }
    Ok(Plan {
        census,
        count: requested,
        apic,
    })
}

/// Logical CPU index to xAPIC ID, identity until a plan is published. The
/// BSP publishes once, before any AP is started; afterwards it is read
/// only. `repr(transparent)` over bytes: assembly indexes it directly.
#[repr(transparent)]
pub struct ApicMap<const N: usize>([AtomicU8; N]);

impl<const N: usize> ApicMap<N> {
    pub const fn identity() -> Self {
        let mut ids = [const { AtomicU8::new(0) }; N];
        let mut index = 0;
        while index < N {
            ids[index] = AtomicU8::new(index as u8);
            index += 1;
        }
        Self(ids)
    }

    /// Stores `ids` for indexes `0..ids.len()`. Refuses, storing nothing,
    /// when there are too many, one is the broadcast ID, or two are equal.
    pub fn publish(&self, ids: &[u8]) -> bool {
        if ids.len() > N
            || ids
                .iter()
                .enumerate()
                .any(|(index, id)| u32::from(*id) == BROADCAST || ids[..index].contains(id))
        {
            return false;
        }
        for (slot, id) in self.0.iter().zip(ids) {
            slot.store(*id, Ordering::Release);
        }
        true
    }

    /// The xAPIC ID that addresses logical CPU `index`.
    pub fn apic(&self, index: usize) -> u8 {
        self.0[index].load(Ordering::Acquire)
    }

    /// The logical index of the processor whose hardware xAPIC ID is
    /// `apic`, among the first `count` CPUs.
    pub fn index(&self, apic: u8, count: usize) -> Option<u8> {
        self.0[..count.min(N)]
            .iter()
            .position(|slot| slot.load(Ordering::Acquire) == apic)
            .map(|index| index as u8)
    }
}

#[cfg(test)]
mod tests;
