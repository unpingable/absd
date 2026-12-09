//! Human-readable binary units for filesystem reports.
pub fn human_size(bytes: u64) -> String {
    let mut unit = 1u64;
    let mut suffixes = ["B", "K", "M", "G", "T", "P", "E"].into_iter();
    let mut suffix = suffixes.next().unwrap();
    while bytes / unit >= 1024 {
        unit *= 1024;
        suffix = suffixes.next().unwrap();
    }
    if unit == 1 {
        format!("{bytes}{suffix}")
    } else {
        // Round to one decimal place using integer arithmetic.
        let tenths = (u128::from(bytes) * 10 + u128::from(unit / 2)) / u128::from(unit);
        format!("{}.{}{suffix}", tenths / 10, tenths % 10)
    }
}
