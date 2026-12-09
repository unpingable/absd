//! Saved native thread-pointer validation.

use crate::layout::{USER_REGION_BASE, USER_REGION_END};

pub const IA32_FS_BASE: u32 = 0xc000_0100;

pub fn validate(value: u64) -> Result<(), i64> {
    validate_in(value, false)
}

/// As `validate`, for a process whose address space is low-base when `low`:
/// the pointer must lie in that process's own region.
pub fn validate_in(value: u64, low: bool) -> Result<(), i64> {
    let region = if low {
        crate::layout::LOW_REGION_MIN..crate::layout::LOW_REGION_END
    } else {
        USER_REGION_BASE..USER_REGION_END
    };
    if value == 0 || region.contains(&value) {
        Ok(())
    } else {
        Err(crate::syscall::ERROR_INVALID)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::ERROR_INVALID;

    #[test]
    fn zero_and_canonical_user_envelope_addresses_are_accepted() {
        for value in [
            0,
            USER_REGION_BASE,
            USER_REGION_BASE + 4096,
            USER_REGION_END - 1,
        ] {
            assert_eq!(validate(value), Ok(()));
        }
    }

    #[test]
    fn outside_or_noncanonical_addresses_are_refused() {
        for value in [
            1,
            USER_REGION_BASE - 1,
            USER_REGION_END,
            0x0000_8000_0000_0000,
            u64::MAX,
        ] {
            assert_eq!(validate(value), Err(ERROR_INVALID));
        }
    }

    #[test]
    fn a_fresh_native_task_has_no_thread_pointer() {
        assert_eq!(crate::process::Task::EMPTY.thread_pointer, 0);
    }
}
