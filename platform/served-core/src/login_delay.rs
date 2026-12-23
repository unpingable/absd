pub fn seconds(failures: u32) -> u64 {
    (1u64 << failures.min(5)).min(30)
}
