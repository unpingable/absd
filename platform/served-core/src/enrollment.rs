//! First ordinary operator key only. The configuration owner still commits
//! and activates it. The caller cannot select a management key destination.
use crate::{
    authorized_keys::{parse_authorized, public_blob},
    config_owner::{Origin, Owner, Phase},
    config_request::Request,
    key_download::Download,
};
use absd_net::{
    appnet::{Context, Policy, parse_ipv4},
    stream::Service,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use sha2::{Digest, Sha256};

pub enum Action {
    Reply(String),
    Install(Request),
    Start,
}
enum Stage {
    Fetch(Download),
    Ready(Vec<u8>, String),
    Failed(String),
}
struct Offer {
    origin: Origin,
    revision: u64,
    handle: String,
    code: String,
    until: u64,
    network: Option<u64>,
    stage: Stage,
}
#[derive(Default)]
pub struct Manager(Option<Offer>);

fn ready(bytes: &[u8]) -> Result<Stage, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "Invalid public key")?
        .trim_end();
    if bytes.len() > 1024 || text.contains(['\n', '\r']) {
        return Err("Expected one Ed25519 public key".into());
    }
    let keys = parse_authorized(text)?;
    let [key] = keys.as_slice() else {
        return Err("Expected one Ed25519 public key".into());
    };
    let blob = public_blob(key);
    Ok(Stage::Ready(
        format!("ssh-ed25519 {}\n", STANDARD.encode(&blob)).into_bytes(),
        format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&blob))),
    ))
}
fn revision(owner: &Owner) -> Result<u64, String> {
    let state = owner.state.ok_or("No installed configuration")?;
    if !owner.ssh_admission()
        || owner.phase != Phase::Stable
        || owner.error.is_some()
        || owner.admission_blocked
        || state.pending != 0
        || state.good != owner.active_id
        || owner.active != owner.desired
    {
        return Err("Configuration is changing or unavailable. Retry when stable.".into());
    }
    Ok(state.revision)
}
impl Offer {
    // Preserve a failed fetch for its next poll, never a confirmation right.
    fn fetch_timeout(&mut self, now: u64) {
        self.stage = Stage::Failed(
            "SSH key download timed out. Check the address and that the source is serving /key. No key installed.".into(),
        );
        self.until = now.saturating_add(30_000);
    }

    fn reply(&self) -> Result<Action, String> {
        let h = &self.handle;
        Ok(Action::Reply(match &self.stage {
            Stage::Fetch(_) => format!("WAIT {h}"),
            Stage::Failed(e) => return Err(e.clone()),
            Stage::Ready(_, fp) => format!(
                "READY {h}\nOperator key  {fp}\nCompare with ssh-keygen -lf on the source computer.\nIf identical, run ssh-enroll confirm {} to allow SSH login.\nOtherwise run ssh-enroll cancel.\n",
                self.code
            ),
        }))
    }
}
impl Manager {
    pub fn request(
        &mut self,
        owner: &Owner,
        origin: Origin,
        bytes: &[u8],
        now: u64,
    ) -> Result<Action, String> {
        if !origin.local || origin.generation == 0 {
            return Err("Use the active local console".into());
        }
        if bytes == b"KEY1START" && owner.phase == Phase::Apply {
            return Ok(Action::Reply("APPLYING".into()));
        }
        let rev = revision(owner)?;
        let keys = parse_authorized(
            std::str::from_utf8(&owner.active.0[2]).map_err(|_| "Invalid key list")?,
        )?;
        if bytes == b"KEY1START" {
            return if keys.is_empty() {
                Err("No key enrolled. Run ssh-enroll IP or ssh-enroll file PATH.".into())
            } else {
                Ok(Action::Start)
            };
        }
        if !keys.is_empty() {
            return Err("SSH keys already enrolled. Use ssh-enroll start. No keys changed.".into());
        }
        let stage = if let Some(data) = bytes.strip_prefix(b"KEY1FILE ") {
            ready(data)?
        } else if let Some(addr) = bytes.strip_prefix(b"KEY1GET ") {
            let addr = std::str::from_utf8(addr).map_err(|_| "Invalid address")?;
            let (host, port) = addr.split_once(':').unwrap_or((addr, "8080"));
            let ip = parse_ipv4(host).ok_or("Use a LAN IPv4 address")?;
            let port = port.parse::<u16>().map_err(|_| "Invalid port")?;
            if port == 0
                || !matches!(ip, [10, ..] | [172, 16..=31, ..] | [192, 168, ..])
                || !Policy::parse(owner.net_access())
                    .map_err(|_| "Invalid network policy")?
                    .allows_literal(ip, port, Context::Local)
            {
                return Err(
                    "LAN destination unavailable under current policy. Use ssh-enroll file PATH."
                        .into(),
                );
            }
            Stage::Fetch(Download::new(ip, port))
        } else {
            let p = self.0.as_mut().ok_or("No pending key. Start again.")?;
            let words = std::str::from_utf8(bytes)
                .map_err(|_| "Invalid request")?
                .split_ascii_whitespace()
                .collect::<Vec<_>>();
            if p.origin != origin
                || words.get(1) != Some(&p.handle.as_str())
                || now >= p.until
                || rev != p.revision
            {
                return Err("Offer expired or changed. Start again.".into());
            }
            match words.as_slice() {
                ["KEY1POLL", _] => return p.reply(),
                ["KEY1CANCEL", _] => {
                    p.until = 0;
                    return Ok(Action::Reply("Cancelled. No changes.".into()));
                }
                ["KEY1YES", _, code] if matches!(p.stage, Stage::Ready(..)) => {
                    p.until = 0;
                    if *code != p.code {
                        return Err("Confirmation mismatch. No changes. Start again.".into());
                    }
                    let Stage::Ready(data, _) = &p.stage else {
                        unreachable!()
                    };
                    return Ok(Action::Install(Request::Apply {
                        revision: rev,
                        replacements: vec![(2, data.clone())],
                    }));
                }
                _ => return Err("Invalid enrollment request".into()),
            }
        };
        if self
            .0
            .as_ref()
            .is_some_and(|p| matches!(p.stage, Stage::Fetch(_)))
        {
            return Err("Transfer in progress. Retry shortly.".into());
        }
        let mut random = [0; 18];
        getrandom::fill(&mut random).map_err(|_| "Fresh randomness unavailable")?;
        let handle = random[..16].iter().map(|b| format!("{b:02x}")).collect();
        let code = format!(
            "{:04}",
            u16::from_be_bytes([random[16], random[17]]) % 10000
        );
        let until = now.saturating_add(if matches!(stage, Stage::Fetch(_)) {
            10000
        } else {
            180000
        });
        let offer = Offer {
            origin,
            revision: rev,
            handle,
            code,
            until,
            network: None,
            stage,
        };
        let result = offer.reply();
        self.0 = Some(offer);
        result
    }
    pub fn step<S: Service + ?Sized>(
        &mut self,
        stack: &mut S,
        cursor: &mut u16,
        now: u64,
        generation: u64,
        online: bool,
        pid: Option<u64>,
        owner: &Owner,
    ) {
        let Some(p) = self.0.as_mut() else { return };
        let current = pid == Some(p.origin.generation) && revision(owner).ok() == Some(p.revision);
        if now >= p.until || !current {
            if let Stage::Fetch(d) = &mut p.stage {
                d.abort(stack);
                if current && p.until != 0 {
                    p.fetch_timeout(now);
                    return;
                }
            }
            self.0 = None;
            return;
        }
        if let Stage::Fetch(d) = &mut p.stage {
            let result = if !online || *p.network.get_or_insert(generation) != generation {
                Err("Network changed or offline".into())
            } else {
                d.step(stack, cursor)
            };
            if matches!(result, Ok(None)) {
                return;
            }
            d.abort(stack);
            p.stage = result
                .and_then(|bytes| ready(&bytes.unwrap()))
                .unwrap_or_else(Stage::Failed);
            p.until = now.saturating_add(180000);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use absd_fsd::config::{Snapshot, State};
    #[test]
    fn confirmation_is_local_single_use_and_bound_to_empty_revision() {
        let mut o = Owner::unavailable(
            Snapshot::ssh([
                b"address dhcp\n".to_vec(),
                b"port 22\n".to_vec(),
                b"# No remote keys enrolled".to_vec(),
                b"local\n".to_vec(),
            ]),
            String::new(),
        );
        o.error = None;
        o.runtime_available = true;
        o.admission_blocked = false;
        o.active_id = 1;
        o.state = Some(State {
            revision: 4,
            good: 1,
            previous: 0,
            pending: 0,
            next: 2,
        });
        let mut m = Manager::default();
        let a = Origin {
            session: 1,
            generation: 2,
            local: true,
        };
        let mut expired = Offer {
            origin: a,
            revision: 4,
            handle: "previous".into(),
            code: "1234".into(),
            until: 10_000,
            network: None,
            stage: Stage::Fetch(Download::new([10, 0, 0, 1], 8080)),
        };
        expired.fetch_timeout(10_000);
        m.0 = Some(expired);
        assert!(
            matches!(m.request(&o,a,b"KEY1POLL previous",10_001),Err(e) if e.contains("timed out"))
        );
        assert!(m.request(&o, a, b"KEY1YES previous 1234", 10_001).is_err());
        assert!(
            matches!(m.request(&o,a,b"KEY1POLL previous",40_000),Err(e) if e.contains("expired"))
        );
        let key = format!("ssh-ed25519 {}", STANDARD.encode(public_blob(&[7; 32])));
        let req = format!("KEY1FILE {key} comment\n");
        assert!(
            m.request(&o, Origin { local: false, ..a }, req.as_bytes(), 0)
                .is_err()
        );
        assert!(ready(format!("{key}\n{key}").as_bytes()).is_err());
        assert!(
            matches!(m.request(&o,a,req.as_bytes(),0),Ok(Action::Reply(s)) if s.contains("SHA256:")&&!s.contains("comment"))
        );
        let p = m.0.as_ref().unwrap();
        let yes = format!("KEY1YES {} {}", p.handle, p.code);
        assert!(
            m.request(&o, Origin { generation: 9, ..a }, yes.as_bytes(), 1)
                .is_err()
        );
        assert!(m.request(&o, a, yes.as_bytes(), 180000).is_err());
        o.state.as_mut().unwrap().revision += 1;
        assert!(m.request(&o, a, yes.as_bytes(), 1).is_err());
        o.state.as_mut().unwrap().revision -= 1;
        assert!(
            matches!(m.request(&o,a,yes.as_bytes(),1),Ok(Action::Install(Request::Apply{revision:4,replacements})) if replacements==vec![(2,format!("{key}\n").into_bytes())])
        );
        assert!(m.request(&o, a, yes.as_bytes(), 1).is_err());
        o.active.0[2] = key.into_bytes();
        o.desired = o.active.clone();
        assert!(m.request(&o, a, req.as_bytes(), 2).is_err());
    }
}
