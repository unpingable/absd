//! Bounded, fair inputs for the network owner's common readiness wait.

/// Other handles beside the NIC (the kernel allows eleven in total).
pub const MAX_INPUTS: usize = 10;

pub fn window(inputs: &[u64], cursor: &mut usize) -> Vec<u64> {
    if inputs.len() <= MAX_INPUTS {
        return inputs.to_vec();
    }
    let start = *cursor % inputs.len();
    let selected: Vec<u64> = inputs
        .iter()
        .cycle()
        .skip(start)
        .take(MAX_INPUTS)
        .copied()
        .collect();
    *cursor = (start + MAX_INPUTS) % inputs.len();
    selected
}

pub fn take_unread(non_nic_ready: &mut bool) -> bool {
    std::mem::take(non_nic_ready)
}

pub fn legacy_wait_after_unread(
    non_nic_ready: bool,
    progress: bool,
    start_moved: bool,
) -> bool {
    non_nic_ready && !progress && !start_moved
}

#[cfg(test)]
mod tests {
    use super::{MAX_INPUTS, legacy_wait_after_unread, take_unread, window};

    #[test]
    fn oversized_input_sets_rotate_without_losing_sources() {
        let inputs: Vec<u64> = (1..=27).collect();
        let mut cursor = 0;
        let first = window(&inputs, &mut cursor);
        assert_eq!(first.len(), MAX_INPUTS);
        assert_eq!(first, (1..=MAX_INPUTS as u64).collect::<Vec<_>>());
        let second = window(&inputs, &mut cursor);
        let third = window(&inputs, &mut cursor);
        let fourth = window(&inputs, &mut cursor);
        assert_eq!(fourth, (4..=13).collect::<Vec<_>>());
        let mut seen: Vec<u64> = [first, second, third].concat();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen, inputs);
    }

    #[test]
    fn unread_non_nic_wake_uses_the_legacy_wait_once() {
        assert!(legacy_wait_after_unread(true, false, false));
        assert!(!legacy_wait_after_unread(true, true, false));
        assert!(!legacy_wait_after_unread(true, false, true));
        assert!(!legacy_wait_after_unread(false, false, false));
    }

    #[test]
    fn an_unread_wake_applies_only_to_the_next_pass() {
        let mut non_nic_ready = true;
        let unread = take_unread(&mut non_nic_ready);
        assert!(!legacy_wait_after_unread(unread, true, false));
        let unread = take_unread(&mut non_nic_ready);
        assert!(!legacy_wait_after_unread(unread, false, false));

        non_nic_ready = true;
        let unread = take_unread(&mut non_nic_ready);
        assert!(legacy_wait_after_unread(unread, false, false));
        let unread = take_unread(&mut non_nic_ready);
        assert!(!legacy_wait_after_unread(unread, false, false));
    }

    #[test]
    fn small_input_sets_do_not_move_the_cursor() {
        let inputs = vec![4, 8, 15];
        let mut cursor = 0;
        assert_eq!(window(&inputs, &mut cursor), inputs);
        assert_eq!(cursor, 0);
    }
}
