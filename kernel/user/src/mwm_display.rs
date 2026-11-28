pub fn bgrx(color: u8) -> [u8; 4] {
    [(color & 3) << 6, color & 0x1c, color & 0xe0, 0]
}

pub fn present_request(
    sequence: u64,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    generation: u64,
    payload_len: usize,
) -> Option<[u8; 48]> {
    let pitch = width.checked_mul(4)? as usize;
    if width == 0
        || height == 0
        || payload_len != pitch.checked_mul(height as usize)?
        || payload_len > 65_536
    {
        return None;
    }
    let mut request = [0; 48];
    request[..8].copy_from_slice(&sequence.to_le_bytes());
    request[8..12].copy_from_slice(&x.to_le_bytes());
    request[12..16].copy_from_slice(&y.to_le_bytes());
    request[16..20].copy_from_slice(&width.to_le_bytes());
    request[20..24].copy_from_slice(&height.to_le_bytes());
    request[24..28].copy_from_slice(&(width * 4).to_le_bytes());
    request[28..32].copy_from_slice(&(1u32 | (32 << 8)).to_le_bytes());
    request[32..40].copy_from_slice(&(payload_len as u64).to_le_bytes());
    request[40..48].copy_from_slice(&generation.to_le_bytes());
    Some(request)
}
