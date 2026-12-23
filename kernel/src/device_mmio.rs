//! The one writer of a contained device's registers (steward ruling
//! 2026-12-05 on outcome (iii), condition 2, made structural after Codex
//! review r3: each earlier round found one more site that touched a device
//! after its unit was lost). Every register store of the contained drivers
//! (AHCI, NVMe, xHCI, RTL8125, I219 and the q35 and #116 EDU) goes through
//! here, as does every read that changes the device (the I219's
//! read-to-clear ICR) and every read of a fixture's device after its
//! withdrawal; configuration space goes through `pci::port::write`, which
//! asks the same gate. A refused access writes nothing and reads nothing.
//! `stop_authority::tests::no_contained_driver_touches_a_register_except_through_the_gate`
//! pins that no contained driver stores to a register any other way.
use crate::contain::device_touch_allowed;
use crate::pci::Function;

/// A 32-bit register store to `function`'s `address`. Returns whether it
/// was written.
pub fn write32(function: Function, address: u64, value: u32) -> bool {
    if !device_touch_allowed(function) {
        return false;
    }
    unsafe { core::ptr::write_volatile(address as *mut u32, value) };
    true
}

/// A 64-bit register store, as [`write32`].
pub fn write64(function: Function, address: u64, value: u64) -> bool {
    if !device_touch_allowed(function) {
        return false;
    }
    unsafe { core::ptr::write_volatile(address as *mut u64, value) };
    true
}

/// A 16-bit register store, as [`write32`].
pub fn write16(function: Function, address: u64, value: u16) -> bool {
    if !device_touch_allowed(function) {
        return false;
    }
    unsafe { core::ptr::write_volatile(address as *mut u16, value) };
    true
}

/// An 8-bit register store, as [`write32`].
pub fn write8(function: Function, address: u64, value: u8) -> bool {
    if !device_touch_allowed(function) {
        return false;
    }
    unsafe { core::ptr::write_volatile(address as *mut u8, value) };
    true
}

/// A 32-bit register read that changes the device (read-to-clear), or one
/// the caller must not make once the device is left alone. `None`: refused,
/// nothing read.
pub fn read32_touching(function: Function, address: u64) -> Option<u32> {
    if !device_touch_allowed(function) {
        return None;
    }
    Some(unsafe { core::ptr::read_volatile(address as *const u32) })
}

/// A 64-bit register read under the gate, as [`read32_touching`].
#[cfg(any(test, feature = "contain-qemu-fixture"))]
pub fn read64_touching(function: Function, address: u64) -> Option<u64> {
    if !device_touch_allowed(function) {
        return None;
    }
    Some(unsafe { core::ptr::read_volatile(address as *const u64) })
}
