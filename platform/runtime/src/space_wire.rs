//! SPACE's existing payload decoder; strict validation is opt-in for diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Space {
    pub block_bytes: u32,
    pub data_blocks: u32,
    pub free_blocks: u32,
    pub filesystem_id: u64,
    /// Commit sequence durable on the device; not a source freshness clock.
    pub commit: u64,
}
fn fields(payload: &[u8]) -> Result<(Space, u32), i64> {
    if payload.len() != 32 {
        return Err(-5);
    }
    let word = |at| u32::from_le_bytes(payload[at..at + 4].try_into().unwrap());
    Ok((
        Space {
            block_bytes: word(0),
            data_blocks: word(4),
            free_blocks: word(8),
            filesystem_id: u64::from_le_bytes(payload[16..24].try_into().unwrap()),
            commit: u64::from_le_bytes(payload[24..32].try_into().unwrap()),
        },
        word(12),
    ))
}
/// Preserve legacy SPACE acceptance; existing callers keep their contract.
pub fn decode(payload: &[u8]) -> Result<Space, i64> {
    fields(payload).map(|(s, _)| s)
}
pub fn decode_strict(payload: &[u8]) -> Result<Space, i64> {
    let (space, reserved) = fields(payload)?;
    if reserved != 0
        || space.block_bytes != 4096
        || space.data_blocks == 0
        || space.free_blocks > space.data_blocks
    {
        return Err(-22);
    }
    Ok(space)
}
