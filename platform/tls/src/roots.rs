//! The root store `https-fetch` uses when no pinned issuer is provisioned.
//!
//! The anchors are constants compiled in from the `webpki-roots` crate, which
//! the rustls project generates from the Common CA Database (CCADB) report of
//! Mozilla's included CA certificates with the Websites trust bit. The data
//! is used under the CCADB Data Usage Terms (CDLA-Permissive-2.0).
//!
//! The crate archive is pinned in `Cargo.lock` and `PIN.json`. `COUNT` and
//! `SHA256` pin what that archive contributes: a different anchor set does
//! not start, and replacing the store therefore takes a reviewed change here.
use rustls::{RootCertStore, pki_types::TrustAnchor};
use std::sync::Arc;

pub const SOURCE: &str = "webpki-roots 1.0.12 (CCADB: Mozilla included CA certificates, Websites trust bit)";
pub const COUNT: usize = 112;
pub const SHA256: &str = "1925fc997229d40eae5749d78d23e26a70d9477ed170fb60c60188681ef330a5";

fn field(context: &mut ring::digest::Context, bytes: &[u8]) {
    context.update(&(bytes.len() as u64).to_be_bytes());
    context.update(bytes);
}

/// SHA-256 over the anchors in order: the count, then each anchor's subject,
/// public key and name constraints, every field preceded by its length.
pub fn digest(anchors: &[TrustAnchor<'_>]) -> String {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(&(anchors.len() as u64).to_be_bytes());
    for anchor in anchors {
        field(&mut context, anchor.subject.as_ref());
        field(&mut context, anchor.subject_public_key_info.as_ref());
        match &anchor.name_constraints {
            None => context.update(&[0]),
            Some(constraints) => {
                context.update(&[1]);
                field(&mut context, constraints.as_ref());
            }
        }
    }
    crate::fetch::hex(context.finish().as_ref())
}

/// A store of exactly the pinned anchors, or a refusal.
pub fn checked(
    anchors: &[TrustAnchor<'static>],
    count: usize,
    sha256: &str,
) -> Result<Arc<RootCertStore>, &'static str> {
    if anchors.is_empty() || anchors.len() != count || digest(anchors) != sha256 {
        return Err("the built-in root store differs from its pinned identity");
    }
    Ok(Arc::new(RootCertStore {
        roots: anchors.to_vec(),
    }))
}

#[cfg(feature = "root-store")]
pub fn builtin() -> Result<Arc<RootCertStore>, &'static str> {
    checked(webpki_roots::TLS_SERVER_ROOTS, COUNT, SHA256)
}

#[cfg(not(feature = "root-store"))]
pub fn builtin() -> Result<Arc<RootCertStore>, &'static str> {
    Err("this build has no root store; provision a pinned issuer")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::Der;

    fn anchor(subject: &'static [u8], constraints: Option<&'static [u8]>) -> TrustAnchor<'static> {
        TrustAnchor {
            subject: Der::from_slice(subject),
            subject_public_key_info: Der::from_slice(b"key"),
            name_constraints: constraints.map(Der::from_slice),
        }
    }

    #[test]
    fn a_store_that_differs_from_its_pin_in_any_field_or_order_is_refused() {
        let a = anchor(b"a", None);
        let b = anchor(b"b", Some(b"limit"));
        let set = [a.clone(), b.clone()];
        let pin = digest(&set);
        assert_eq!(checked(&set, 2, &pin).unwrap().len(), 2);
        assert!(checked(&set, 3, &pin).is_err());
        assert!(checked(&[], 0, &digest(&[])).is_err());
        for other in [
            vec![b.clone(), a.clone()],
            vec![a.clone()],
            vec![a.clone(), b.clone(), a.clone()],
            vec![a.clone(), anchor(b"b", None)],
            vec![a.clone(), anchor(b"b", Some(b"limiT"))],
            vec![anchor(b"ab", None), anchor(b"", Some(b"limit"))],
        ] {
            assert_ne!(digest(&other), pin);
            assert!(checked(&other, other.len(), &pin).is_err());
        }
    }

    #[cfg(feature = "root-store")]
    #[test]
    fn the_compiled_store_is_the_pinned_one() {
        assert_eq!(
            (webpki_roots::TLS_SERVER_ROOTS.len(), digest(webpki_roots::TLS_SERVER_ROOTS)),
            (COUNT, SHA256.to_string())
        );
        assert_eq!(builtin().unwrap().len(), COUNT);
    }

    #[cfg(not(feature = "root-store"))]
    #[test]
    fn a_build_without_the_store_refuses() {
        assert!(builtin().is_err());
    }
}
