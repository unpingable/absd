//! Read-only ICMPv4 feedback for current native UDP grants.
//!
//! This is advisory correlation, not authenticated provenance. The engine
//! still implements IPv4, UDP and echo. No ICMP transmission or route change
//! is exposed to a client. See docs/NATIVE-ICMP.md for the restricted scope.

/// A quote must name one of the last four successful NIC submissions for
/// this grant and arrive within this bound. NIC success is not wire delivery.
pub const RECENT_MS: u64 = 1000;
/// Deliberate native UDP policy, not an IPv4 minimum-MTU conformance claim.
/// Smaller advice is ignored so one report cannot exclude classic DNS data.
pub const MIN_MTU: u16 = 576;
/// Advice can lower admission for one bounded episode, without refreshing
/// this deadline when another quote arrives during the same episode.
pub const CEILING_MS: u64 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    DestinationUnreachable {
        code: u8,
    },
    TimeExceeded {
        code: u8,
    },
    /// Zero means an older router supplied no next-hop MTU. Accepted
    /// nonzero advice lowers this grant's UDP admission for CEILING_MS.
    FragmentationNeeded {
        mtu: u16,
    },
}
