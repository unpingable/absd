//! Launch profiles are platform data. The kernel receives only explicit
//! process-rights records, never a profile name or path-based policy.
extern crate alloc;

use alloc::vec::Vec;

pub const RIGHT_EXECUTE_MEMORY: u64 = 1 << 9;
pub const SPAWN_HANDLE_COPY_PROCESS_RIGHTS: u64 = 2;
pub const PROBE: u64 = 0x4558_4543;
pub const V1: i64 = 0x4558_4543_0001;
pub const ERROR_NOT_IMPLEMENTED: i64 = -38;
pub const SPAWN_CONSTRUCT_EXECUTE_MEMORY: u64 = 1 << 44;

pub const fn construction_flags(rights: u64) -> u64 {
    if rights == RIGHT_EXECUTE_MEMORY {
        SPAWN_CONSTRUCT_EXECUTE_MEMORY
    } else {
        0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaunchProfile {
    pub executable_memory: bool,
}

impl LaunchProfile {
    pub const NONE: Self = Self {
        executable_memory: false,
    };
    pub const EXECUTE_MEMORY: Self = Self {
        executable_memory: true,
    };

    pub fn for_path(path: &[u8]) -> Self {
        let Some(rest) = path.strip_prefix(b"/runtime/") else {
            return Self::NONE;
        };
        let canonical = !rest.is_empty()
            && rest.split(|&byte| byte == b'/').all(|part| {
                !part.is_empty() && part != b"." && part != b".."
            });
        if canonical {
            Self::EXECUTE_MEMORY
        } else {
            Self::NONE
        }
    }

    pub const fn rights(self) -> u64 {
        if self.executable_memory {
            RIGHT_EXECUTE_MEMORY
        } else {
            0
        }
    }
}

/// A no-handle spawn record. Append after ordinary records so the console's
/// input position is explicit; the kernel compacts it out of the child vector.
pub fn append_process_rights(copies: &mut Vec<[u64; 3]>, profile: LaunchProfile) {
    if profile.executable_memory {
        copies.push([0, RIGHT_EXECUTE_MEMORY, SPAWN_HANDLE_COPY_PROCESS_RIGHTS]);
    }
}

/// Negotiate before constructing anything. Ordinary launches do not probe.
pub fn negotiate(profile: LaunchProfile, probe: impl FnOnce() -> i64) -> Result<u64, i64> {
    if !profile.executable_memory {
        return Ok(0);
    }
    if probe() == V1 {
        Ok(RIGHT_EXECUTE_MEMORY)
    } else {
        Err(ERROR_NOT_IMPLEMENTED)
    }
}
