//! Definitions shared by the ABSD kernel and its userspace programs.
//!
//! Anything both sides must agree on lives here so it cannot drift: the
//! `int 0x80` numbers and error values, the fixed user virtual layout, the
//! embedded program catalog order, and the `wait` outcome record encoding.
#![no_std]

pub mod declared_image;
#[cfg(feature = "executable-memory-experiment")]
pub mod executable;
pub mod foreign;
pub mod keyboard;
pub mod layout;
#[cfg(feature = "memory-object-experiment")]
pub mod memory;
pub mod nic;
pub mod program;
pub mod status;
pub mod syscall;

/// The generation of the kernel syscall ABI: the numbers, argument
/// conventions, record layouts, and error values in this crate, taken as one
/// unit. `abi_version` (syscall 42) returns it. Any change that would make a
/// program built against the previous definitions misbehave (a renumbered or
/// re-purposed syscall, a changed record layout or error meaning) increments
/// it; adding a syscall that older programs never call does not. The
/// platform repository hand-copies the syscall table rather than depending on
/// this crate, and compiles in the same value; its runtime refuses to start
/// (status 103) when the kernel answers anything else.
///
/// A new error value returned only where the previous generation disabled
/// the device (`nic_send`'s `ERROR_NO_CARRIER`, a transmit bound expiring
/// without carrier) does not increment it: `ERROR_IO` keeps its meaning,
/// and a program built against the previous definitions already treats the
/// call as fallible.
/// `wait_readable` (0x7fa8) is additive: old binaries retain their existing
/// calls, and an old ABI 1 kernel reports -38 for the new call.
/// `wait_outcome_pc` (0x7faa) is additive in the same way: `wait` and its
/// 32-byte record are unchanged, and an older generation-2 kernel reports
/// -38, so callers fall back to `wait` without the PC.
/// `wait_crash_record` (0x7fab) and `SPAWN_CRASH_RECORD` are additive too:
/// an older kernel answers -38 to the call and ERROR_INVALID to the flag,
/// and `construct(0, 0, SPAWN_CRASH_RECORD_PROBE)` tells them apart first.
/// Generation 2 requires staged spawn (48-51): the platform runtime always
/// uses it, so generation-1 kernels must be refused at process startup.
pub const KERNEL_ABI: u64 = 2;
