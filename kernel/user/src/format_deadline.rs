//! Fixed allowance for a dedicated format-import worker, never a reader.
pub const fn worker_wait_ticks(normal: u64, format_import: bool, worker: bool) -> u64 {
    if format_import && worker && normal < 600_000 {
        600_000
    } else {
        normal
    }
}

/// Init's worker policy, including the pre-existing served/NIC precedence.
pub const fn select(
    normal: u64,
    format_import: bool,
    worker: bool,
    served: bool,
    nic_ticks: Option<u64>,
) -> u64 {
    if worker && served {
        u64::MAX
    } else if worker && let Some(ticks) = nic_ticks {
        ticks
    } else {
        worker_wait_ticks(normal, format_import, worker)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_gib_scan_has_a_finite_allowance_beyond_the_ordinary_deadline() {
        // At the observed ~3.75 runs/tick, 524288 eight-sector reads
        // need ~140000 ticks before file import begins.
        let limit = worker_wait_ticks(120_000, true, true);
        assert!(200_000 < limit);
        assert_eq!(limit, 600_000);
    }

    #[test]
    fn ordinary_workers_readers_and_builder_limits_are_preserved() {
        for normal in [120_000, 7_200_000, 28_800_000] {
            assert_eq!(worker_wait_ticks(normal, false, true), normal);
            assert_eq!(worker_wait_ticks(normal, true, false), normal);
            assert_eq!(worker_wait_ticks(normal, false, false), normal);
            if normal > 600_000 {
                assert_eq!(worker_wait_ticks(normal, true, true), normal);
            }
        }
    }
    #[test]
    fn served_and_nic_policies_win_even_with_format_flag() {
        assert_eq!(select(120_000, true, true, true, Some(1_000)), u64::MAX);
        assert_eq!(select(120_000, true, true, false, Some(1_000)), 1_000);
        assert_eq!(
            select(120_000, true, true, false, Some(3_600_000)),
            3_600_000
        );
        assert_eq!(select(120_000, true, false, true, Some(1_000)), 120_000);
        assert_eq!(select(120_000, true, true, false, None), 600_000);
    }
}
