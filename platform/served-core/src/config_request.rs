//! Shell-only configuration requests. File bytes come from the shell's own
//! read authority; this protocol never lends the owner channel to applications.
#[allow(dead_code)]
#[path = "../../fsd/src/config_components.rs"]
mod declarations;
pub use declarations::{
    LABELS as COMPONENTS, MAX_APPLY_REQUEST, MAX_FILE, MAX_TRIAL_SECONDS, MIN_TRIAL_SECONDS,
    NET_ACCESS,
};
#[derive(Clone, Debug, PartialEq, Eq)]
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub enum Request {
    Show(Option<usize>),
    Hostname(Option<Vec<u8>>),
    Check {
        component: usize,
        bytes: Vec<u8>,
    },
    Try {
        revision: u64,
        component: usize,
        seconds: u16,
        bytes: Vec<u8>,
    },
    Apply {
        revision: u64,
        replacements: Vec<(usize, Vec<u8>)>,
    },
    Confirm(u64),
    Rollback(u64),
    /// Install the documented default of a component that has no policy at
    /// all. Never replaces one.
    Migrate {
        revision: u64,
        component: usize,
    },
}
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], String> {
    if input.len() < n {
        return Err("truncated configuration request".into());
    }
    let (a, b) = input.split_at(n);
    *input = b;
    Ok(a)
}
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
fn number(input: &mut &[u8]) -> Result<u64, String> {
    Ok(u64::from_le_bytes(take(input, 8)?.try_into().unwrap()))
}
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
fn component(input: &mut &[u8]) -> Result<usize, String> {
    let c = take(input, 1)?[0] as usize;
    if c >= COMPONENTS.len() {
        return Err("unknown configuration component".into());
    }
    Ok(c)
}
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
fn file(input: &mut &[u8]) -> Result<Vec<u8>, String> {
    let n = u16::from_le_bytes(take(input, 2)?.try_into().unwrap()) as usize;
    if !(1..=MAX_FILE).contains(&n) {
        return Err(format!(
            "configuration input must contain 1..{MAX_FILE} bytes"
        ));
    }
    Ok(take(input, n)?.to_vec())
}
/// Validate typed callers too, before indexing a snapshot or touching the store.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub fn validate_replacements(replacements: &[(usize, Vec<u8>)]) -> Result<(), String> {
    if !(1..=COMPONENTS.len()).contains(&replacements.len()) {
        return Err(format!(
            "apply requires 1..{} distinct components",
            COMPONENTS.len()
        ));
    }
    let mut seen = [false; COMPONENTS.len()];
    for (component, bytes) in replacements {
        let entry = seen
            .get_mut(*component)
            .ok_or("unknown configuration component")?;
        if *entry {
            return Err("duplicate configuration component".into());
        }
        *entry = true;
        if !(1..=MAX_FILE).contains(&bytes.len()) {
            return Err(format!(
                "configuration input must contain 1..{MAX_FILE} bytes"
            ));
        }
    }
    Ok(())
}
impl Request {
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn decode(mut bytes: &[u8]) -> Result<Self, String> {
        let op = take(&mut bytes, 1)?[0];
        let request = match op {
            0 => {
                let value = take(&mut bytes, 1)?[0];
                Self::Show(if value == 255 {
                    None
                } else if usize::from(value) < COMPONENTS.len() {
                    Some(value as usize)
                } else {
                    return Err("unknown configuration component".into());
                })
            }
            1 => Self::Check {
                component: component(&mut bytes)?,
                bytes: file(&mut bytes)?,
            },
            2 => {
                let revision = number(&mut bytes)?;
                let component = component(&mut bytes)?;
                let seconds = u16::from_le_bytes(take(&mut bytes, 2)?.try_into().unwrap());
                if !(MIN_TRIAL_SECONDS..=MAX_TRIAL_SECONDS).contains(&seconds) {
                    return Err(format!(
                        "trial window must be {MIN_TRIAL_SECONDS}..{MAX_TRIAL_SECONDS} seconds"
                    ));
                }
                Self::Try {
                    revision,
                    component,
                    seconds,
                    bytes: file(&mut bytes)?,
                }
            }
            5 => {
                if bytes.len() + 1 > MAX_APPLY_REQUEST {
                    return Err("configuration Apply request exceeds bound".into());
                }
                let revision = number(&mut bytes)?;
                let mut replacements = Vec::new();
                while !bytes.is_empty() {
                    if replacements.len() == COMPONENTS.len() {
                        return Err("too many configuration components".into());
                    }
                    replacements.push((component(&mut bytes)?, file(&mut bytes)?));
                }
                validate_replacements(&replacements)?;
                Self::Apply {
                    revision,
                    replacements,
                }
            }
            7 => Self::Hostname(None),
            8 => Self::Hostname(Some(file(&mut bytes)?)),
            6 => Self::Migrate {
                revision: number(&mut bytes)?,
                component: component(&mut bytes)?,
            },
            3 => Self::Confirm(number(&mut bytes)?),
            4 => Self::Rollback(number(&mut bytes)?),
            _ => return Err("unknown configuration operation".into()),
        };
        if !bytes.is_empty() {
            return Err("trailing configuration request data".into());
        }
        Ok(request)
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Hostname(None) => out.push(7),
            Self::Hostname(Some(name)) => {
                out.push(8);
                out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                out.extend_from_slice(name);
            }
            Self::Show(c) => out.extend_from_slice(&[0, c.map_or(255, |v| v as u8)]),
            Self::Check { component, bytes } => {
                out.extend_from_slice(&[1, *component as u8]);
                out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                out.extend_from_slice(bytes);
            }
            Self::Try {
                revision,
                component,
                seconds,
                bytes,
            } => {
                out.push(2);
                out.extend_from_slice(&revision.to_le_bytes());
                out.push(*component as u8);
                out.extend_from_slice(&seconds.to_le_bytes());
                out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                out.extend_from_slice(bytes);
            }
            Self::Apply {
                revision,
                replacements,
            } => {
                out.push(5);
                out.extend_from_slice(&revision.to_le_bytes());
                let mut ordered: Vec<_> = replacements.iter().collect();
                ordered.sort_by_key(|(component, _)| *component);
                for (component, bytes) in ordered {
                    out.push(*component as u8);
                    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                    out.extend_from_slice(bytes);
                }
            }
            Self::Migrate { revision, component } => {
                out.push(6);
                out.extend_from_slice(&revision.to_le_bytes());
                out.push(*component as u8);
            }
            Self::Confirm(id) | Self::Rollback(id) => {
                out.push(if matches!(self, Self::Confirm(_)) {
                    3
                } else {
                    4
                });
                out.extend_from_slice(&id.to_le_bytes());
            }
        }
        out
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn typed_requests_round_trip_and_reject_truncation_trailing_and_bounds() {
        for request in [
            Request::Show(None),
            Request::Show(Some(3)),
            Request::Check {
                component: 0,
                bytes: b"address x".to_vec(),
            },
            Request::Try {
                revision: 9,
                component: 2,
                seconds: 30,
                bytes: b"public".to_vec(),
            },
            Request::Apply {
                revision: 9,
                replacements: vec![(2, b"public".to_vec())],
            },
            Request::Confirm(7),
            Request::Rollback(7),
            Request::Migrate {
                revision: 9,
                component: NET_ACCESS,
            },
        ] {
            let bytes = request.encode();
            assert_eq!(Request::decode(&bytes), Ok(request));
            for n in 0..bytes.len() {
                assert!(Request::decode(&bytes[..n]).is_err());
            }
            let mut extra = bytes;
            extra.push(0);
            assert!(Request::decode(&extra).is_err());
        }
        assert!(
            Request::decode(
                &Request::Try {
                    revision: 9,
                    component: 2,
                    seconds: 4,
                    bytes: b"public".to_vec()
                }
                .encode()
            )
            .is_err()
        );
    }

    #[test]
    fn apply_single_golden_and_sorted_maximum_replacements() {
        let request = Request::Apply {
            revision: 9,
            replacements: vec![(2, b"public".to_vec())],
        };
        assert_eq!(request.encode(), b"\x05\x09\0\0\0\0\0\0\0\x02\x06\0public");
        // The first four lengths are the ones the four-component set had.
        for (count, length) in [(1, 4108), (2, 8207), (3, 12306), (4, 16405), (5, 20504)] {
            let replacements: Vec<_> = (0..count)
                .rev()
                .map(|c| (c, vec![b'a' + c as u8; 4096]))
                .collect();
            let encoded = Request::Apply {
                revision: 9,
                replacements,
            }
            .encode();
            assert_eq!(encoded.len(), length);
            let decoded = Request::decode(&encoded).unwrap();
            let Request::Apply { replacements, .. } = &decoded else {
                panic!("Apply")
            };
            assert_eq!(
                replacements.iter().map(|p| p.0).collect::<Vec<_>>(),
                (0..count).collect::<Vec<_>>()
            );
            assert_eq!(decoded.encode(), encoded);
        }
    }
    #[test]
    fn apply_refuses_bad_collections_lengths_and_partial_tuples() {
        let mut header = vec![5];
        header.extend_from_slice(&9u64.to_le_bytes());
        assert!(Request::decode(&header).is_err());
        for entries in [
            vec![(0, vec![1]), (0, vec![2])],
            vec![(5, vec![1])],
            vec![(NET_ACCESS, vec![])],
            vec![(255, vec![1])],
            vec![(0, vec![])],
            vec![(0, vec![1; 4097])],
            vec![(0, vec![1; 65535])],
            (0..6).map(|_| (0, vec![1])).collect(),
        ] {
            assert!(
                Request::decode(
                    &Request::Apply {
                        revision: 9,
                        replacements: entries
                    }
                    .encode()
                )
                .is_err()
            );
        }
        for tail in [vec![0], vec![0, 1], vec![0, 2, 0, 1]] {
            let mut bytes = header.clone();
            bytes.extend(tail);
            assert!(Request::decode(&bytes).is_err());
        }
        let mut bytes = Request::Apply {
            revision: 9,
            replacements: vec![(0, vec![1])],
        }
        .encode();
        bytes.push(1);
        assert!(
            Request::decode(&bytes).is_err(),
            "partial next tuple must not be discarded"
        );
        let mut show = Request::Show(None).encode();
        show.push(0);
        assert!(Request::decode(&show).is_err());
    }
    #[test]
    fn net_access_is_the_fifth_component_and_the_first_four_keep_their_numbers() {
        // The second component keeps its number; a no-SSH image calls it
        // `remote` (fsd/src/config_components.rs).
        let second = if cfg!(feature = "no-ssh") { "remote" } else { "sshd" };
        assert_eq!(COMPONENTS, ["network", second, "authorized-keys", "hostname", "net-access"]);
        assert_eq!(NET_ACCESS, 4);
        let request = Request::Apply {
            revision: 9,
            replacements: vec![(NET_ACCESS, b"absd-net-access/1\n".to_vec())],
        };
        assert_eq!(request.encode(), b"\x05\x09\0\0\0\0\0\0\0\x04\x12\0absd-net-access/1\n");
        assert_eq!(Request::decode(&request.encode()), Ok(request));
        assert_eq!(Request::decode(&[0, 4]), Ok(Request::Show(Some(NET_ACCESS))));
        // A shell built before the component existed never sends 4; one built
        // after it is refused by an older sshd exactly as component 5 is here.
        assert!(Request::decode(&[0, 5]).is_err());
        assert!(Request::decode(&[1, 5, 1, 0, b'x']).is_err());
    }
}
