//! Local console only. Existing V1 tokens remain usable on old images.
//! Only the provisioned first-enrollment family allows a torn write to be retried.
use absd_fsd::write_guard::{self, LOCAL_PENDING as PENDING};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

// Read and replace the same record on both sides of the control channel.
pub const VERIFIER_PATH: &str = match core::str::from_utf8(write_guard::LOCAL_PATH) {
    Ok(path) => path,
    Err(_) => panic!("invalid local account path"),
};

const PREFIX: &str = "ABSD-LOCAL-2 operator ";
const ROUNDS: u32 = 600_000;
#[derive(Clone)]
pub enum Verifier {
    Token([u8; 32]),
    Passphrase([u8; 16], [u8; 32]),
}

// PBKDF2-HMAC-SHA256, one 32-byte output block. SHA-256's block size
// is 64. Cache the inner and outer hash states for this derivation only.
pub struct Derivation {
    inner: Sha256,
    outer: Sha256,
    salt: [u8; 16],
    u: [u8; 32],
    out: [u8; 32],
    remaining: u32,
}

pub fn valid_password(input: &[u8]) -> bool {
    (12..=128).contains(&input.len())
        && input.iter().all(|b| matches!(b, 32..=126))
        && input.iter().any(u8::is_ascii_graphic)
}

impl Derivation {
    pub fn start(input: &[u8], salt: [u8; 16]) -> Option<Self> {
        if !valid_password(input) {
            return None;
        }
        let mut key = [0u8; 64];
        if input.len() > 64 {
            key[..32].copy_from_slice(&Sha256::digest(input));
        } else {
            key[..input.len()].copy_from_slice(input);
        }
        let inner = Sha256::new().chain_update(key.map(|b| b ^ 0x36));
        let outer = Sha256::new().chain_update(key.map(|b| b ^ 0x5c));
        key.fill(0);
        let mut first = [0u8; 20];
        first[..16].copy_from_slice(&salt);
        first[19] = 1;
        let u = outer
            .clone()
            .chain_update(inner.clone().chain_update(first).finalize())
            .finalize()
            .into();
        Some(Self {
            inner,
            outer,
            salt,
            u,
            out: u,
            remaining: ROUNDS - 1,
        })
    }

    // ABSD has no threads. Yield to every network, session and liveness
    // poll between slices. Never retain a plaintext passphrase here.
    pub fn step(&mut self) -> Option<Verifier> {
        let count = self.remaining.min(1024);
        for _ in 0..count {
            let digest = self.inner.clone().chain_update(self.u).finalize();
            self.u = self.outer.clone().chain_update(digest).finalize().into();
            for (o, b) in self.out.iter_mut().zip(self.u) {
                *o ^= b;
            }
        }
        self.remaining -= count;
        (self.remaining == 0).then_some(Verifier::Passphrase(self.salt, self.out))
    }

    #[cfg(test)]
    fn finish(mut self) -> Verifier {
        loop {
            if let Some(v) = self.step() {
                return v;
            }
        }
    }
}

#[cfg(test)]
fn derive(input: &[u8], salt: &[u8; 16], rounds: u32) -> [u8; 32] {
    let mut job = Derivation::start(input, *salt).unwrap();
    job.remaining = rounds - 1;
    let Verifier::Passphrase(_, out) = job.finish() else {
        unreachable!()
    };
    out
}

impl Verifier {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PENDING.len() {
            return None;
        }
        if let Some(data) = write_guard::saved_local(bytes) {
            return Some(Self::Passphrase(
                data[..16].try_into().ok()?,
                data[16..].try_into().ok()?,
            ));
        }
        let line = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
        if let Some(encoded) = line.strip_prefix(PREFIX) {
            let data = STANDARD.decode(encoded).ok()?;
            if data.len() != 48 {
                return None;
            }
            return Some(Self::Passphrase(
                data[..16].try_into().ok()?,
                data[16..].try_into().ok()?,
            ));
        }
        let hex = line.strip_prefix("ABSD-LOCAL-1 operator ")?;
        if !hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return None;
        }
        let mut digest = [0; 32];
        for (i, b) in digest.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Self::Token(digest))
    }
    #[cfg(test)]
    pub fn enroll(input: &[u8], salt: [u8; 16]) -> Option<Self> {
        Some(Derivation::start(input, salt)?.finish())
    }
    pub fn encode(&self) -> Vec<u8> {
        let Self::Passphrase(salt, hash) = self else {
            unreachable!()
        };
        let mut data = [0; 48];
        data[..16].copy_from_slice(salt);
        data[16..].copy_from_slice(hash);
        write_guard::local_record(&data).to_vec()
    }

    pub fn password(&self) -> bool {
        matches!(self, Self::Passphrase(..))
    }

    pub fn verify(&self, input: &[u8]) -> bool {
        let Self::Passphrase(salt, _) = self else {
            return self.verify_token(input);
        };
        let Some(mut work) = Derivation::start(input, *salt) else {
            return false;
        };
        loop {
            if let Some(computed) = work.step() {
                return self.matches(&computed);
            }
        }
    }

    pub fn matches(&self, computed: &Self) -> bool {
        match (self, computed) {
            (Self::Passphrase(a, expected), Self::Passphrase(b, actual)) if a == b => {
                expected
                    .iter()
                    .zip(actual)
                    .fold(0u8, |d, (a, b)| d | (a ^ b))
                    == 0
            }
            _ => false,
        }
    }
    pub fn verify_token(&self, input: &[u8]) -> bool {
        let (expected, actual): (&[u8; 32], [u8; 32]) = match self {
            Self::Token(v)
                if input.len() == 32
                    && input
                        .iter()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
            {
                (v, Sha256::digest(input).into())
            }
            _ => return false,
        };
        expected.iter().zip(actual).fold(0u8, |d, (a, b)| d | a ^ b) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enrolled_random_token_only() {
        let token = b"000102030405060708090a0b0c0d0e0f";
        let digest = Sha256::digest(token)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let v = Verifier::parse(format!("ABSD-LOCAL-1 operator {digest}\n").as_bytes()).unwrap();
        assert!(v.verify_token(token));
        assert!(v.verify(token));
        assert!(!v.verify_token(b"password"));
        assert!(!v.verify_token(b"000102030405060708090a0b0c0d0e0e"));
        assert!(Verifier::parse(b"ABSD-LOCAL-1 operator xyz\n").is_none());
        assert!(
            Verifier::parse(format!("ABSD-LOCAL-1 operator {digest}\nextra").as_bytes()).is_none()
        );
    }
}

#[cfg(test)]
#[test]
fn local_passphrase_vectors() {
    let salt = core::array::from_fn(|i| i as u8);
    assert_eq!(
        derive(b"correct long phrase", &salt, 2)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "918c7080ff2c76d82c0619470150259a2d67d58ab58458266bbe72e521371dce"
    );
    assert!(Verifier::parse(PENDING).is_none());
    assert!(Verifier::enroll(b"short", salt).is_none());
    let v = Verifier::enroll(b"correct long phrase", salt).unwrap();
    let bytes = v.encode();
    assert_eq!(bytes.len(), PENDING.len());
    let saved = Verifier::parse(&bytes).unwrap();
    assert!(saved.verify(b"correct long phrase"));
    assert!(!saved.verify(b"incorrect long phrase"));
    assert!(saved.matches(&v));
    assert!(!saved.matches(&Verifier::enroll(b"incorrect long phrase", salt).unwrap()));
    assert!(Verifier::parse(&bytes[..bytes.len() - 1]).is_none());
}

#[test]
fn cooperative_derivation_keeps_the_full_work_factor() {
    const EXPECTED: [u8; 32] = [
        15, 237, 55, 47, 226, 167, 140, 44, 41, 162, 215, 36, 209, 182, 43, 57, 255, 138, 233, 242,
        88, 209, 34, 153, 198, 231, 142, 32, 211, 37, 6, 86,
    ];
    let input = b"correct long phrase";
    let salt = core::array::from_fn(|i| i as u8);
    let start = std::time::Instant::now();
    let mut job = Derivation::start(input, salt).unwrap();
    let mut slices = 0;
    let mut longest = std::time::Duration::ZERO;
    let result = loop {
        let at = std::time::Instant::now();
        let done = job.step();
        longest = longest.max(at.elapsed());
        slices += 1;
        if let Some(v) = done {
            break v;
        }
    };
    eprintln!(
        "PBKDF2 600000 rounds {:?} slices={slices} max={longest:?}",
        start.elapsed()
    );
    assert_eq!(slices, 586);
    let expected = Verifier::Passphrase(salt, EXPECTED);
    assert!(expected.matches(&result));
    assert!(!write_guard::retry_local(&result.encode()));
    let legacy = format!(
        "{PREFIX}{}\n",
        STANDARD.encode([salt.as_slice(), EXPECTED.as_slice()].concat())
    );
    assert!(Verifier::parse(legacy.as_bytes()).unwrap().matches(&result));
    assert!(!write_guard::retry_local(legacy.as_bytes()));
}
