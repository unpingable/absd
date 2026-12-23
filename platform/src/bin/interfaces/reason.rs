// NIC query 256, version 1. Older kernels leave the tail zero.
pub fn stop(record: &[u8; 256]) -> Option<&str> {
    if &record[152..156] != b"WHY1" {
        return None;
    }
    let text = record[156..].split(|b| *b == 0).next()?;
    if text.is_empty() || !text.iter().all(|b| (32..=126).contains(b)) {
        return None;
    }
    Some(core::str::from_utf8(text).ok()?.trim_end()).filter(|s| !s.is_empty())
}

#[test]
fn old_valid_and_damaged() {
    let mut r = [0; 256];
    assert_eq!(stop(&r), None);
    let msg = b"WHY1RxTrouble(16) RX descriptor stall";
    r[152..152 + msg.len()].copy_from_slice(msg);
    assert_eq!(stop(&r), Some("RxTrouble(16) RX descriptor stall"));
    r[156] = 27;
    assert_eq!(stop(&r), None);
}
