//! Authorized-account public keys, independent of the SSH host-key implementation.

use std::io;
use std::path::Path;
use base64::Engine;

/// The OpenSSH wire blob of an Ed25519 public key.
pub fn public_blob(public: &[u8; 32]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(51);
    for part in [&b"ssh-ed25519"[..], &public[..]] {
        blob.extend_from_slice(&(part.len() as u32).to_be_bytes());
        blob.extend_from_slice(part);
    }
    blob
}

/// Load the Ed25519 public keys admitted for remote authentication.
pub fn load_authorized(path: &Path) -> io::Result<Vec<[u8; 32]>> {
    let text = std::fs::read_to_string(path)?;
    parse_authorized(&text).map_err(|message| {
        io::Error::new(io::ErrorKind::InvalidData, format!("{}: {message}", path.display()))
    })
}

/// Parse `ssh-ed25519` lines; options and other key types are refused.
pub fn parse_authorized(text: &str) -> Result<Vec<[u8; 32]>, String> {
    if text.trim_end() == "# No remote keys enrolled" {
        return Ok(Vec::new());
    }
    let mut keys = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        let kind = words.next().unwrap_or_default();
        if kind != "ssh-ed25519" {
            return Err(format!("line {}: only plain ssh-ed25519 keys are accepted", number + 1));
        }
        let blob = words
            .next()
            .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
            .ok_or_else(|| format!("line {}: key is not base64", number + 1))?;
        if blob.len() != 51 || blob[..19] != public_blob(&[0; 32])[..19] {
            return Err(format!("line {}: not an ssh-ed25519 key blob", number + 1));
        }
        keys.push(blob[19..].try_into().unwrap());
    }
    if keys.is_empty() {
        return Err("no keys".into());
    }
    Ok(keys)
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
        assert!(parse_authorized(&format!("command=\"x\" {line}")).is_err());
        assert!(parse_authorized("ssh-rsa AAAA x").is_err());
        assert!(parse_authorized("ssh-ed25519 AAAA x").is_err());
    }
}
