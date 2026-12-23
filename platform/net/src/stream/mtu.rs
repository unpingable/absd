//! Experimental, explicit-grant TCP fragmentation-needed refusal.
//! No MSS mutation, recovery, retransmission, route cache or peer authentication.
pub const VERSION: u8 = 4;
pub const STATUS: u8 = 17;
pub const RECENT_MS: u64 = 1000;
pub const HISTORY: usize = 4;
pub const MIN_MTU: u16 = 576;
