//! The engine's secrets: one 128-bit RFC 6528 ISN key per TCP table (IPv4
//! and IPv6) and the start of the IPv4 identification sequence.
//!
//! A reachable stack takes them from the platform entropy source and fails
//! closed without one ([`Secret::platform`]): it refuses to open rather than
//! run with keys an off-path attacker could predict. On ABSD the source is
//! RDRAND through `absd_runtime::random_fill` (the pinned getrandom RDRAND
//! backend std uses). The host build of this `no_std` crate has no platform
//! source, so host callers pass a secret explicitly; host tests use
//! [`Secret::from_test_seed`], which is predictable by design.
//!
//! Before #156 N3 the keys were derived from one 64-bit seed (the first half
//! of the boot id XOR the clock on ABSD, the MAC XOR the clock elsewhere).
//! The boot id is readable by every process of the boot and stamped into
//! authority traces, so it is not a secret, and 64 bits cannot key a
//! 128-bit SipHash.

use core::fmt;

use crate::route::ConfigError;

/// Engine secrets; `Debug` never shows them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Secret {
    pub(crate) tcp4: [u64; 2],
    pub(crate) tcp6: [u64; 2],
    pub(crate) identification: u16,
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

fn word(bytes: &[u8; Secret::BYTES], at: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(word)
}

impl Secret {
    /// Entropy drawn per stack: two 128-bit keys and 16 identification bits.
    pub const BYTES: usize = 34;

    /// Every byte is used: bytes 0..16 key IPv4 TCP, 16..32 key IPv6 TCP,
    /// 32..34 start the IPv4 identification sequence.
    pub fn from_bytes(bytes: [u8; Self::BYTES]) -> Self {
        Self {
            tcp4: [word(&bytes, 0), word(&bytes, 8)],
            tcp6: [word(&bytes, 16), word(&bytes, 24)],
            identification: u16::from_le_bytes([bytes[32], bytes[33]]),
        }
    }

    /// Draws [`Self::BYTES`] from `fill`. Any failure, a partial fill
    /// included, refuses with `ConfigError::Entropy`; nothing weaker is
    /// substituted.
    pub fn draw<E>(fill: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<Self, ConfigError> {
        let mut bytes = [0u8; Self::BYTES];
        fill(&mut bytes).map_err(|_| ConfigError::Entropy)?;
        Ok(Self::from_bytes(bytes))
    }

    /// From the platform entropy source, or `ConfigError::Entropy` when
    /// there is none (always on the host build).
    pub fn platform() -> Result<Self, ConfigError> {
        #[cfg(target_os = "absd")]
        return Self::draw(absd_runtime::random_fill);
        #[cfg(not(target_os = "absd"))]
        Err(ConfigError::Entropy)
    }

    /// PREDICTABLE: a deterministic secret for host tests, examples and
    /// measurement. Never for a stack an adversary can reach.
    pub fn from_test_seed(seed: u64) -> Self {
        let key = |seed: u64| {
            [
                seed ^ 0x5157_8f2c_c3a4_9e01,
                seed.rotate_left(32) ^ 0x9e37_79b9_7f4a_7c15,
            ]
        };
        Self {
            tcp4: key(seed),
            tcp6: key(seed ^ 0x6e33_7463_7036_0001),
            identification: (seed ^ (seed >> 16) ^ (seed >> 32) ^ (seed >> 48)) as u16,
        }
    }
}
