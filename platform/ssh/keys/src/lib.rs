#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! Host key and authorized keys.
//!
//! The host key is an ed25519 seed (32 bytes) generated once from the
//! system entropy source (`getrandom`; on ABSD its RDRAND backend) and kept
//! in a file. It is replaced only when the operator asks for it explicitly.
//! Authorized keys are `ssh-ed25519` lines of an OpenSSH `authorized_keys`
//! file; options and other key types are refused, not ignored.

use std::fs;
use std::io;
use std::path::Path;

use base64::Engine;
use sha2::{Digest, Sha256};
use sunset::SignKey;
use sunset::ed25519_dalek::SigningKey;

pub use absd_served_core::authorized_keys::{load_authorized, parse_authorized, public_blob};

pub const SEED_BYTES: usize = 32;

pub struct HostKey {
    pub key: SignKey,
    pub public: [u8; 32],
    pub generated: bool,
}

impl HostKey {
    /// The OpenSSH wire blob of the public key.
    pub fn blob(&self) -> Vec<u8> {
        public_blob(&self.public)
    }

    /// `ssh-ed25519 <base64>` as in a known_hosts line.
    pub fn openssh_public(&self) -> String {
        format!("ssh-ed25519 {}", base64::engine::general_purpose::STANDARD.encode(self.blob()))
    }

    /// `SHA256:<base64 without padding>` as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.blob());
        format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest))
    }
}

fn from_seed(seed: [u8; SEED_BYTES], generated: bool) -> HostKey {
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    HostKey { key: SignKey::Ed25519(signing), public, generated }
}

/// Loads the host key seed at `path`, or creates it when the file does not
/// exist (or when `regenerate` is set). A file of any other length is
/// refused, never overwritten.
///
/// A new seed is written to `<path>.new` (create-new), synced, and renamed
/// over `path` by `install`, then the directory is synced where the
/// platform can.
#[cfg_attr(target_os = "absd", allow(dead_code))]
pub fn load_or_create(
    path: &Path,
    regenerate: bool,
    install: impl Fn(&Path, &Path) -> io::Result<()>,
) -> io::Result<HostKey> {
    if !regenerate {
        match fs::read(path) {
            Ok(bytes) => {
                let seed: [u8; SEED_BYTES] = bytes.as_slice().try_into().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("host key {} is {} bytes, not {SEED_BYTES}", path.display(), bytes.len()),
                    )
                })?;
                return Ok(from_seed(seed, false));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    let mut seed = [0u8; SEED_BYTES];
    getrandom::fill(&mut seed).map_err(|error| io::Error::other(format!("entropy: {error}")))?;
    let staging = path.with_extension("new");
    match fs::remove_file(&staging) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&staging)?;
    file.write_all(&seed)?;
    file.sync_all()?;
    drop(file);
    install(&staging, path)?;
    Ok(from_seed(seed, true))
}

/// Loads an existing host key seed (on ABSD the file server creates it;
/// sshd only reads it). A file of any other length is refused.
#[cfg_attr(unix, allow(dead_code))]
pub fn load(path: &Path) -> io::Result<HostKey> {
    let bytes = fs::read(path)?;
    let seed: [u8; SEED_BYTES] = bytes.as_slice().try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("host key {} is {} bytes, not {SEED_BYTES}", path.display(), bytes.len()),
        )
    })?;
    Ok(from_seed(seed, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorized_parse() {
        let key = [7u8; 32];
        let line = format!(
            "ssh-ed25519 {} op@host\n",
            base64::engine::general_purpose::STANDARD.encode(public_blob(&key))
        );
        assert_eq!(parse_authorized(&format!("# c\n\n{line}")).unwrap(), vec![key]);
        assert!(parse_authorized("").is_err());
        assert!(parse_authorized("# No remote keys enrolled   ").unwrap().is_empty());
        assert!(parse_authorized("# No remote keys enrolled\nbad").is_err());
        assert!(parse_authorized(&format!("command=\"x\" {line}")).is_err());
        assert!(parse_authorized("ssh-rsa AAAA x").is_err());
        assert!(parse_authorized("ssh-ed25519 AAAA x").is_err());
    }
}
