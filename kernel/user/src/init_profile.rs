//! Extracted-family init selection; remaining legacy modes stay production.
pub const fn accepts(mode: u64, test_profile: bool) -> bool {
    test_profile
        == matches!(
            mode,
            absd_abi::program::INIT_MODE_SUITE
                | absd_abi::program::INIT_MODE_FUZZ
                | absd_abi::program::INIT_MODE_MACHINE_RECOVER_TEST
                | absd_abi::program::INIT_MODE_SMP_LIFECYCLE
                | absd_abi::program::INIT_MODE_SMP_CREATED_STOP
                | absd_abi::program::INIT_MODE_HOSTILE
                | absd_abi::program::INIT_MODE_FPU_TEST
                | absd_abi::program::INIT_MODE_RT_TEST
                | absd_abi::program::INIT_MODE_RT_CLASS
        )
}

/// The existing first enrollment check; other production checks stay in init.
pub const fn enrollment_mode_accepts(mode: u64) -> bool {
    mode == absd_abi::program::INIT_MODE_DURABLE
}

#[cfg(test)]
mod tests {
    use super::*;
    use absd_abi::program::*;

    #[test]
    fn enrollment_refuses_recovery_and_preserves_durable_admission() {
        assert!(!enrollment_mode_accepts(INIT_MODE_MACHINE_RECOVER_TEST));
        assert!(!enrollment_mode_accepts(INIT_MODE_FUZZ));
        assert!(enrollment_mode_accepts(INIT_MODE_DURABLE));
        assert!(!enrollment_mode_accepts(INIT_MODE_SERVED_FSD));
    }

    #[test]
    fn fuzz_requires_test_profile_and_preserves_ordinary_boots() {
        assert!(!accepts(INIT_MODE_FUZZ, false));
        assert!(accepts(INIT_MODE_FUZZ, true));
        assert!(accepts(INIT_MODE_SHELL, false));
        assert!(accepts(INIT_MODE_SERVED_FSD, false));
    }

    #[test]
    fn machine_recovery_requires_test_profile() {
        assert!(!accepts(INIT_MODE_MACHINE_RECOVER_TEST, false));
        assert!(accepts(INIT_MODE_MACHINE_RECOVER_TEST, true));
        assert!(accepts(INIT_MODE_SERVED_FSD, false));
    }

    #[test]
    fn smp_lifecycle_pair_requires_test_profile() {
        for mode in [INIT_MODE_SMP_LIFECYCLE, INIT_MODE_SMP_CREATED_STOP] {
            assert!(!accepts(mode, false));
            assert!(accepts(mode, true));
        }
        assert!(accepts(INIT_MODE_SHELL, false));
    }

    #[test]
    fn ordinary_options_cannot_select_extracted_fixture() {
        assert!(!accepts(INIT_MODE_HOSTILE, false));
        assert!(!accepts(INIT_MODE_FPU_TEST, false));
        assert!(!accepts(INIT_MODE_RT_TEST, false));
        assert!(!accepts(INIT_MODE_RT_CLASS, false));
    }

    #[test]
    fn suite_requires_test_profile() {
        // #185: the mode-0 suite is test-init only; production refuses it.
        assert!(!accepts(INIT_MODE_SUITE, false));
        assert!(accepts(INIT_MODE_SUITE, true));
        assert!(accepts(INIT_MODE_SHELL, false));
        assert!(!accepts(INIT_MODE_SHELL, true));
    }

    #[test]
    fn qualification_cannot_silently_boot_production() {
        assert!(!accepts(INIT_MODE_SERVED_FSD, true));
        assert!(accepts(INIT_MODE_HOSTILE, true));
        assert!(accepts(INIT_MODE_FPU_TEST, true));
        assert!(accepts(INIT_MODE_RT_TEST, true));
        assert!(accepts(INIT_MODE_RT_CLASS, true));
    }

    #[test]
    fn refusal_leaves_ordinary_selection_usable() {
        assert!(!accepts(INIT_MODE_HOSTILE, false));
        assert!(!accepts(INIT_MODE_FPU_TEST, false));
        assert!(accepts(INIT_MODE_SERVED_FSD, false));
        assert!(accepts(INIT_MODE_SHELL, false));
    }
}
