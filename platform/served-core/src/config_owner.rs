//! Configuration admission and runtime transition state owned by SSHD. The
//! store owns persistence; the SSHD loop owns the NIC and observed active state.
use crate::{
    config_request::{COMPONENTS, NET_ACCESS, Request},
    etc, keys,
};
use absd_fsd::{
    config::{self, Snapshot, State},
    proto::Reader,
};

#[cfg(not(feature = "no-ssh"))]
const SSH_COMPONENT_LABEL: &str = "sshd";
#[cfg(feature = "no-ssh")]
const SSH_COMPONENT_LABEL: &str = "remote";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin {
    pub session: u64,
    pub generation: u64,
    pub local: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub enum Phase {
    Stable,
    Drain,
    Trial,
    NextBoot,
    Restore,
    UnknownConfirm,
    Apply,
    UnknownApply,
}
#[derive(Clone, Debug)]
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub struct Info {
    pub state: Option<State>,
    pub deadline: Option<u64>,
    pub snapshot: Option<Snapshot>,
}
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub trait Store {
    fn call(&mut self, request: &[u8]) -> Result<Info, String>;
}

/// The guest-tick budget of one configuration exchange, and of settling it
/// after a timeout: the private conversation's own default
/// (`runtime/src/fsd.rs` PRIVATE_EXCHANGE_TICKS). The boot-time call commits
/// through the file server and was observed at 2.6-3.0 s on a loaded KVM
/// host, against the earlier 3000-tick budget.
pub const EXCHANGE_TICKS: u64 = 5000;
pub const TIMEOUT: i64 = -110;

/// One configuration exchange on sshd's own file-server channel. A timed-out
/// exchange is settled by reconciling that exact saved request (no new
/// operation is submitted), so the channel stays usable for every later
/// request and session start; its reply, when it arrives within the second
/// budget, is the answer. Any other refusal is returned as it was.
#[allow(dead_code)]
pub fn settled_exchange(
    request: impl FnOnce(u64) -> Result<(i64, Vec<u8>), i64>,
    reconcile: impl FnOnce(u64) -> Result<(i64, Vec<u8>), i64>,
) -> Result<(i64, Vec<u8>), String> {
    match request(EXCHANGE_TICKS) {
        Err(TIMEOUT) => reconcile(EXCHANGE_TICKS)
            .map_err(|code| format!("configuration channel: timed out, then reconcile refused {code}")),
        other => other.map_err(|code| format!("configuration channel: {code}")),
    }
}
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub fn decode_info(bytes: &[u8]) -> Result<Info, String> {
    let mut r = Reader(bytes);
    let flag = r.u8().ok_or("configuration store returned no state")?;
    if flag == 0 && r.0.is_empty() {
        return Ok(Info {
            state: None,
            deadline: None,
            snapshot: None,
        });
    }
    if !matches!(flag, 1 | 2) {
        return Err("unknown configuration store state".into());
    }
    let state = State::decode(r.take(config::STATE_BYTES).ok_or("truncated selector")?)
        .map_err(|e| format!("selector: {e:?}"))?;
    if (flag == 2) != (state.good == 0) {
        return Err("inconsistent legacy selector".into());
    }
    let deadline = r.u64().ok_or("truncated deadline")?;
    let snapshot = if flag == 1 {
        Some(Snapshot::decode(&mut r).map_err(|e| format!("snapshot: {e:?}"))?)
    } else {
        None
    };
    if !r.0.is_empty() {
        return Err("trailing configuration state".into());
    }
    Ok(Info {
        state: Some(state),
        deadline: if deadline == 0 { None } else { Some(deadline) },
        snapshot,
    })
}
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub fn validate(snapshot: &Snapshot) -> Result<(), String> {
    let mut errors = required_errors(snapshot);
    // Absent is valid and grants nothing. A policy that does not parse is
    // refused here, so `config` never stores one.
    if let Some(error) = net_access_error(&snapshot.0[NET_ACCESS]) {
        errors.push(error);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}
/// Why `bytes` is not a policy, if it is not. The policy engine is linked
/// where the issuer is: on ABSD, and in host tests.
#[cfg(any(target_os = "absd", test))]
fn net_access_error(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    absd_net::appnet::Policy::parse(bytes).err().map(|error| {
        if error.line == 0 {
            "net-access: not a policy file (size or encoding)".into()
        } else {
            format!("net-access: line {} invalid", error.line)
        }
    })
}
/// The Linux reference build of sshd has no application network, no issuer
/// and no configuration owner in use; it does not link the policy engine.
#[cfg(not(any(target_os = "absd", test)))]
fn net_access_error(bytes: &[u8]) -> Option<String> {
    unchecked_net_access_error(bytes)
}
/// What a configuration already stored must satisfy for the machine to run
/// it: network and hostname, plus any SSH components that are present. A
/// stored `net-access` that does not parse (an image can bring one) is not
/// among them. It
/// denies every application network request and stays readable, and the
/// operator repairs it with an ordinary Apply, remotely too; it must not
/// freeze configuration the way a broken address or key file does.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
fn validate_stored(snapshot: &Snapshot) -> Result<(), String> {
    let errors = required_errors(snapshot);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}
fn required_errors(snapshot: &Snapshot) -> Vec<String> {
    let mut errors = Vec::new();
    if let Err(error) = etc::parse_network(&snapshot.0[0]) {
        errors.push(format!("network: {error}"));
    }
    if let Err(error) = etc::parse_remote(&snapshot.0[1]) {
        errors.push(format!("{SSH_COMPONENT_LABEL}: {error}"));
    }
    if !snapshot.0[2].is_empty() {
        match core::str::from_utf8(&snapshot.0[2]) {
            Ok(text) => {
                if let Err(error) = keys::parse_authorized(text) {
                    errors.push(format!("authorized-keys: {error}"));
                }
            }
            Err(_) => errors.push("authorized-keys: invalid UTF-8".into()),
        }
    }
    if let Err(error) = etc::parse_hostname(&snapshot.0[3]) {
        errors.push(format!("hostname: {error}"));
    }
    errors
}

// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
fn action(kind: u8, revision: u64) -> Vec<u8> {
    let mut request = vec![kind];
    request.extend_from_slice(&revision.to_le_bytes());
    request
}
#[derive(Clone, Debug)]
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub struct Owner {
    pub state: Option<State>,
    pub desired: Snapshot,
    pub active: Snapshot,
    pub active_id: u64,
    pub good: Snapshot,
    pub deadline: Option<u64>,
    pub phase: Phase,
    pub error: Option<String>,
    pub runtime_available: bool,
    pub validation_error: bool,
    pub admission_blocked: bool,
    /// Counts changes of the active application network policy. The issuer
    /// retires every scope begun under an earlier count.
    pub net_access_epoch: u64,
    /// The image's own `/etc/net-access.conf` on an installation whose
    /// configuration predates the component. In force while the component is
    /// absent, so that installation keeps its policy as it was. Never stored.
    legacy_net_access: Vec<u8>,
    /// That file exists (possibly unusable): the operator chose a policy.
    legacy_explicit: bool,
    /// What `config migrate` installs. Empty: no default on this machine.
    default_net_access: Vec<u8>,
    follow_network: bool,
    private_filter: bool,
    apply_expected: Option<u64>,
    transport_reply: Option<(Phase, u64, u64)>,
}
impl Owner {
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn unavailable(legacy: Snapshot, error: String) -> Self {
        Self {
            state: None,
            desired: legacy.clone(),
            active: legacy.clone(),
            active_id: 0,
            good: legacy,
            deadline: None,
            phase: Phase::Stable,
            error: Some(error),
            runtime_available: false,
            validation_error: false,
            admission_blocked: true,
            net_access_epoch: 0,
            legacy_net_access: Vec::new(),
            legacy_explicit: false,
            default_net_access: Vec::new(),
            follow_network: false,
            private_filter: false,
            apply_expected: None,
            transport_reply: None,
        }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn open(store: &mut dyn Store, mut legacy: Snapshot) -> Self {
        // First boot imports the fixed-width installer slot. Only the legacy
        // input carries padding. Stored generations retain strict validation.
        let host = &mut legacy.0[3];
        if host.len() == 64 && host.ends_with(b" \n") {
            host.pop();
            while host.last() == Some(&b' ') {
                host.pop();
            }
            host.push(b'\n');
        }
        let mut owner = Self {
            state: None,
            desired: legacy.clone(),
            active: legacy.clone(),
            active_id: 0,
            good: legacy.clone(),
            deadline: None,
            phase: Phase::Stable,
            error: None,
            runtime_available: true,
            validation_error: false,
            admission_blocked: false,
            net_access_epoch: 0,
            legacy_net_access: Vec::new(),
            legacy_explicit: false,
            default_net_access: Vec::new(),
            follow_network: false,
            private_filter: false,
            apply_expected: None,
            transport_reply: None,
        };
        let result = (|| {
            let mut info = store.call(&[config::GET])?;
            if info.state.is_none_or(|s| s.good == 0) {
                let mut request = action(config::INIT, info.state.map_or(0, |s| s.revision));
                legacy.encode(&mut request);
                info = store.call(&request)?;
            }
            let snapshot = info
                .snapshot
                .ok_or("configuration store has no selected snapshot")?;
            owner.state = info.state;
            owner.desired = snapshot.clone();
            owner.active = snapshot.clone();
            owner.good = snapshot.clone();
            match validate_stored(&snapshot) {
                Ok(()) => owner.active_id = info.state.ok_or("missing initialized selector")?.good,
                Err(error) => {
                    owner.validation_error = true;
                    owner.error = Some(format!("stored configuration invalid: {error}"));
                }
            }
            Ok::<_, String>(())
        })();
        if let Err(error) = result {
            owner.error = Some(error);
        }
        owner
    }

    #[cfg(any(test, target_os = "absd"))]
    pub fn open_network_machine(store: &mut dyn Store, legacy: Snapshot, file_exists: bool, resolver: Option<[u8; 4]>) -> Self {
        let fixed = absd_net::appnet::interactive_default(resolver);
        let default = Self::network_default(&legacy, fixed.as_bytes());
        let mut owner = Self::open_machine(store, legacy, file_exists, &default);
        // Migration may happen after a network change in this same boot.
        owner.default_net_access = fixed.into_bytes();
        owner.follow_network = true;
        owner
    }

    fn network_default(snapshot: &Snapshot, fixed: &[u8]) -> Vec<u8> {
        if etc::parse_network(&snapshot.0[0]).is_ok_and(|network| network.dhcp) {
            absd_net::appnet::interactive_default_dhcp().into_bytes()
        } else {
            fixed.to_vec()
        }
    }

    /// [`Owner::open`] for a machine whose image may bring no
    /// `net-access.conf`. `default` is then the policy the first generation
    /// is created with, exactly as the built-in address and hostname are:
    /// stored, shown by `config show net-access`, replaced by `config apply`.
    ///
    /// The default is a grant, so it exists only where it can be revoked. If
    /// the store did not take it (an existing generation without the
    /// component, or storage that could not be read or written), the
    /// component stays absent and every application network request is
    /// refused. A file the image did bring is kept either way, as before.
    ///
    /// A file that is empty or too large to be a component cannot be
    /// stored. It was never a valid policy and it refused everything before
    /// the component existed, so it still does: it is left out of the
    /// configuration (so the other four are created), it counts as the
    /// operator's explicit policy, and neither the default nor a migration
    /// takes its place.
    ///
    /// `file_exists` is whether the machine has an `/etc/net-access.conf` at
    /// all, which its bytes cannot say when there are none.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn open_machine(store: &mut dyn Store, mut legacy: Snapshot, file_exists: bool, default: &[u8]) -> Self {
        if legacy.0[NET_ACCESS].len() > config::MAX_FILE {
            legacy.0[NET_ACCESS].clear();
        }
        let brought = file_exists || !legacy.0[NET_ACCESS].is_empty();
        let file = legacy.0[NET_ACCESS].clone();
        if !brought {
            legacy.0[NET_ACCESS] = default.to_vec();
        }
        let mut owner = Self::open(store, legacy);
        if owner.state.is_none_or(|state| state.good == 0) && !brought {
            for snapshot in [&mut owner.desired, &mut owner.active, &mut owner.good] {
                snapshot.0[NET_ACCESS].clear();
            }
        }
        if owner.active.0[NET_ACCESS].is_empty() {
            // No stored policy: a configuration created before the component
            // existed, or a file that could not be stored. The machine is not
            // given the default, and the file it has stays its policy.
            owner.legacy_net_access = file;
            owner.legacy_explicit = brought;
        }
        owner.default_net_access = default.to_vec();
        owner
    }

    /// [`Owner::open_machine`] where a policy file exists exactly when it
    /// has bytes.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn open_interactive(store: &mut dyn Store, legacy: Snapshot, default: &[u8]) -> Self {
        let exists = !legacy.0[NET_ACCESS].is_empty();
        Self::open_machine(store, legacy, exists, default)
    }

    /// The application network policy in force: the active configuration's
    /// component, or without one the image's own file on an installation
    /// older than the component. Empty means no policy at all.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn net_access(&self) -> &[u8] {
        if self.active.0[NET_ACCESS].is_empty() {
            &self.legacy_net_access
        } else {
            &self.active.0[NET_ACCESS]
        }
    }

    /// `config migrate REV net-access` as the Apply it becomes, or why not.
    /// Only a machine with no policy at all is migrated: a stored policy and
    /// the image's own file are the operator's, and a policy that refuses
    /// everything is as much a policy as any other.
    fn migration(&self, component: usize) -> Result<Vec<(usize, Vec<u8>)>, String> {
        if component != NET_ACCESS {
            return Err("only net-access has a default to migrate to".into());
        }
        if !self.desired.0[NET_ACCESS].is_empty() {
            return Err("net-access already has a policy; migrate never replaces one, including one that refuses everything; use config apply to change it".into());
        }
        if self.legacy_explicit {
            return Err("this machine's /etc/net-access.conf is its policy; migrate never replaces one; use config apply to change it".into());
        }
        if self.default_net_access.is_empty() {
            return Err("no default policy is available here; use config apply".into());
        }
        let policy = if self.follow_network {
            Self::network_default(&self.desired, &self.default_net_access)
        } else {
            self.default_net_access.clone()
        };
        Ok(vec![(NET_ACCESS, policy)])
    }

    fn set_active(&mut self, snapshot: Snapshot) {
        if snapshot.0[NET_ACCESS] != self.active.0[NET_ACCESS] {
            self.net_access_epoch += 1;
        }
        self.active = snapshot;
    }

    #[cfg(any(target_os = "absd", test))]
    pub fn with_private_filter(mut self, enabled: bool) -> Self {
        self.private_filter = enabled;
        self
    }

    fn validate_transport(&self, snapshot: &Snapshot) -> Result<(), String> {
        if self.private_filter
            && (etc::parse_network(&snapshot.0[0])? != etc::Network::QEMU_PRIVATE
                || etc::parse_remote(&snapshot.0[1])?.port != etc::Remote::DEFAULT.port)
        {
            return Err("qemu-private-v1 requires the default QEMU address, gateway and SSH port".into());
        }
        Ok(())
    }

    fn validate_candidate(&self, snapshot: &Snapshot) -> Result<(), String> {
        validate(snapshot)?;
        self.validate_transport(snapshot)
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn absorb(&mut self, info: Info) -> Result<(), String> {
        let state = info.state.ok_or("configuration selector disappeared")?;
        let snapshot = info.snapshot.ok_or("configuration snapshot disappeared")?;
        let validation = validate_stored(&snapshot).and_then(|()| self.validate_transport(&snapshot));
        self.state = Some(state);
        self.desired = snapshot;
        self.deadline = info.deadline;
        self.validation_error = validation.is_err();
        if let Err(error) = validation {
            self.error = Some(format!("stored configuration invalid: {error}"));
            if self.runtime_available {
                return Err(error);
            }
        }
        Ok(())
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn reconcile(&mut self, store: &mut dyn Store) -> Result<(), String> {
        let info = store.call(&[config::GET])?;
        let state = info.state.ok_or("configuration selector disappeared")?;
        let old_phase = self.phase;
        if old_phase == Phase::UnknownApply {
            if state.pending != 0 || info.deadline.is_some() {
                return Err("immediate apply observed a provisional selector".into());
            }
            if Some(state.good) == self.apply_expected {
                if info.snapshot.as_ref() != Some(&self.desired) { return Err("apply selector content differs".into()); }
                self.absorb(info)?;
                self.good = self.desired.clone();
                self.phase = if self.runtime_available { Phase::Apply } else { Phase::Stable };
            } else if Some(state.good) == self.state.map(|old|old.good) {
                if info.snapshot.as_ref() != Some(&self.good) { return Err("prior selector content differs".into()); }
                self.absorb(info)?;
                self.phase = Phase::Stable;
                self.apply_expected = None;
            } else {
                return Err("apply outcome UNKNOWN: unexpected selector".into());
            }
            self.deadline = None;
            self.error = None;
            return Ok(());
        }
        if !self.runtime_available {
            self.absorb(info)?;
            if state.pending == 0 {
                self.good = self.desired.clone();
                self.phase = Phase::Stable;
                if !self.validation_error {
                    self.error = None;
                }
            } else {
                self.phase = Phase::NextBoot;
                if !self.validation_error {
                    self.error = None;
                }
            }
            return Ok(());
        }
        if old_phase == Phase::UnknownConfirm {
            if state.pending == 0 && state.good == self.active_id {
                self.absorb(info)?;
                self.good = self.active.clone();
                self.phase = Phase::Stable;
                self.error = None;
            } else if state.pending == 0 {
                self.absorb(info)?;
                self.phase = Phase::Restore;
                self.error = None;
            } else {
                self.absorb(info)?;
                self.phase = Phase::Trial;
                self.error = None;
            }
        } else if state.pending == 0 && matches!(old_phase, Phase::Trial | Phase::Drain) {
            self.absorb(info)?;
            self.phase = Phase::Restore;
            self.error = None;
        } else {
            self.absorb(info)?;
            if state.pending == 0 && state.good == self.active_id {
                self.error = None;
            }
        }
        Ok(())
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn transport_changes(&self, snapshot: &Snapshot) -> bool {
        etc::parse_network(&snapshot.0[0]) != etc::parse_network(&self.active.0[0])
            || etc::parse_remote(&snapshot.0[1]).map(|s| s.port)
                != etc::parse_remote(&self.active.0[1]).map(|s| s.port)
    }
    /// Configuration administration may be unavailable while a previously
    /// validated listener remains usable. Only runtime failure or a transition
    /// phase fences new SSH connections.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn ssh_admission(&self) -> bool {
        self.runtime_available && matches!(self.phase, Phase::Stable | Phase::Trial | Phase::UnknownConfirm)
    }
    /// Whether an observed listener retirement is still in progress.
    #[allow(dead_code)] // The live caller is ABSD-only.
    pub fn transport_draining(&self, retiring: bool) -> bool {
        retiring && self.runtime_available
    }

    /// The remote session retained for a successful transport-changing reply.
    #[allow(dead_code)] // The live caller is ABSD-only.
    pub fn transport_reply_session(&mut self, target: u64) -> Option<u64> {
        let (phase, expected, session) = self.transport_reply.take()?;
        (phase == self.phase && expected == target).then_some(session)
    }

    fn remember_transport_reply(&mut self, origin: Origin) {
        self.transport_reply = self.target().and_then(|(target, snapshot)| {
            (!origin.local && self.transport_changes(snapshot))
                .then_some((self.phase, target, origin.session))
        });
    }

    /// New application leases must not outlive our ability to restore a
    /// provisional transport. Existing leases keep their original lifecycle.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn new_network_admission(&self) -> bool {
        if !self.runtime_available {
            return false;
        }
        match self.phase {
            Phase::Stable => true,
            Phase::Trial => !self.transport_changes(&self.good),
            _ => false,
        }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn show(&self, component: Option<usize>, now: u64) -> String {
        let header = format!(
            "configuration revision={} stored-good={} stored-pending={} previous={} observed-active={}{} phase={:?} remaining-ms={} storage={}\n{}",
            self.state.map_or(0, |s| s.revision),
            self.state.map_or(0, |s| s.good),
            self.state.map_or(0, |s| s.pending),
            self.state.map_or(0, |s| s.previous),
            if self.runtime_available && self.active_id != 0 {
                self.active_id.to_string()
            } else {
                "unavailable".into()
            },
            if self.runtime_available {
                " runtime=live"
            } else {
                ""
            },
            self.phase,
            self.deadline.map_or(0, |d| d.saturating_sub(now)),
            self.error.as_deref().unwrap_or("ok"),
            if self.runtime_available {
                ""
            } else {
                "Local console only. Changes take effect at the next boot.\n"
            }
        );
        match component {
            // "No policy" and "a policy that refuses" are different states,
            // and say so: the second is shown below as the text it is.
            Some(NET_ACCESS) if self.desired.0[NET_ACCESS].is_empty() => {
                if !self.legacy_net_access.is_empty() {
                    format!(
                        "{header}net-access: not stored in the configuration; this machine's own /etc/net-access.conf is in force:\n{}",
                        String::from_utf8_lossy(&self.legacy_net_access)
                    )
                } else if self.legacy_explicit {
                    format!("{header}net-access: not stored in the configuration; this machine's own /etc/net-access.conf is empty or too large to be a policy; every application network request is refused\n")
                } else {
                    format!("{header}net-access: no policy; every application network request is refused; config migrate REV net-access installs the interactive default\n")
                }
            }
            Some(NET_ACCESS) => format!(
                "{header}net-access policy (explicit; it decides every application network request):\nnet-access desired input:\n{}",
                String::from_utf8_lossy(&self.desired.0[NET_ACCESS])
            ),
            Some(index) => format!(
                "{header}{} desired input:\n{}",
                COMPONENTS[index],
                String::from_utf8_lossy(&self.desired.0[index])
            ),
            None => header,
        }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn request(
        &mut self,
        store: &mut dyn Store,
        origin: Origin,
        request: Request,
        now: u64,
        network_busy: bool,
    ) -> Result<String, String> {
        if let Request::Hostname(None) = request {
            if self.state.is_none() || self.admission_blocked || self.phase == Phase::UnknownApply {
                return Err("Hostname unavailable. Check config show.".into());
            }
            return etc::parse_hostname(&self.desired.0[3]).map(|name| format!("{name}\n"));
        }
        if let Request::Show(component) = request {
            if self.admission_blocked {
                return Ok(self.show(component, now));
            }
            if let Err(error) = self.reconcile(store) {
                self.error = Some(format!("store observation unavailable: {error}"));
            }
            return Ok(self.show(component, now));
        }
        if let Request::Check { component, bytes } = &request {
            let mut snapshot = self.active.clone();
            snapshot.0[*component] = bytes.clone();
            self.validate_candidate(&snapshot)?;
            return Ok(format!(
                "configuration {} valid; no changes made\n",
                COMPONENTS[*component]
            ));
        }
        if self.admission_blocked {
            return Err("configuration mutations frozen; inspect config show and use local recovery".into());
        }
        if matches!(self.phase, Phase::Apply | Phase::UnknownApply) {
            return Err("immediate apply is pending or UNKNOWN; mutations frozen; inspect config show or use local recovery".into());
        }
        if self.phase == Phase::UnknownConfirm {
            return Err("confirmation outcome UNKNOWN; reconcile the selector or use local recovery; mutations frozen".into());
        }
        let state = self
            .state
            .ok_or("configuration storage unavailable; no changes applied")?;
        let renamed = matches!(request, Request::Hostname(Some(_)));
        let migrated = matches!(request, Request::Migrate { .. });
        let request = match request {
            Request::Hostname(Some(mut name)) => {
                name.push(b'\n');
                etc::parse_hostname(&name)?;
                Request::Apply { revision: state.revision, replacements: vec![(3, name)] }
            }
            Request::Migrate { revision, component } => Request::Apply { revision, replacements: self.migration(component)? },
            other => other,
        };
        match request {
            Request::Try {
                revision,
                component,
                seconds,
                bytes,
            } => {
                if COMPONENTS.get(component) == Some(&"authorized-keys") {
                    return Err("authorization changes cannot use a timed trial; use explicit immediate apply".into());
                }
                if COMPONENTS.get(component) == Some(&"hostname") {
                    return Err("hostname changes cannot use a timed trial; use explicit immediate apply".into());
                }
                if component == NET_ACCESS {
                    return Err("application network policy changes cannot use a timed trial; use explicit immediate apply".into());
                }
                if revision != state.revision {
                    return Err("stale configuration revision".into());
                }
                if !self.runtime_available && !origin.local {
                    return Err(
                        "only an authenticated local operator may prepare next-boot recovery"
                            .into(),
                    );
                }
                if self.phase != Phase::Stable
                    || state.pending != 0
                    || (self.error.is_some() && !(self.validation_error && origin.local))
                {
                    return Err("a configuration trial or unresolved storage outcome is pending; inspect config show".into());
                }
                let mut candidate = self.desired.clone();
                candidate.0[component] = bytes;
                self.validate_candidate(&candidate)?;
                let settings = etc::parse_remote(&candidate.0[1])?;
                let confirmed = etc::parse_remote(&self.active.0[1])?;
                if (etc::Remote { port: confirmed.port, ..settings }) != confirmed {
                    return Err("authentication policy changes cannot use a timed trial; use explicit immediate apply".into());
                }
                let transport_changes = self.transport_changes(&candidate);
                if self.runtime_available && network_busy && transport_changes {
                    return Err("configuration busy: application endpoint fencing is unavailable; no change persisted".into());
                }
                let mut command = action(config::TRY, revision);
                command.extend_from_slice(&seconds.to_le_bytes());
                candidate.encode(&mut command);
                let info = store.call(&command).map_err(|error| {
                    self.error = Some(format!("prepare outcome requires inspection: {error}"));
                    error
                })?;
                self.good = if self.runtime_available {
                    self.active.clone()
                } else {
                    self.desired.clone()
                };
                self.absorb(info)?;
                self.phase = if self.runtime_available {
                    Phase::Drain
                } else {
                    Phase::NextBoot
                };
                self.error = None;
                self.validation_error = false;
                self.remember_transport_reply(origin);
                if !self.runtime_available {
                    return Ok(format!(
                        "configuration trial {} persisted for NEXT BOOT; observed runtime unavailable; only local confirmation may commit it, otherwise timeout/reboot restores prior stored selection\n",
                        self.state.unwrap().pending
                    ));
                }
                Ok(format!(
                    "configuration trial {} persisted; {}; establish a NEW candidate-authenticated session and confirm before the monotonic deadline\n",
                    self.state.unwrap().pending,
                    if transport_changes {
                        "remote sessions will disconnect"
                    } else {
                        "existing sessions retain their admitted authority"
                    }
                ))
            }
            Request::Apply { revision, replacements } => {
                crate::config_request::validate_replacements(&replacements)?;
                if revision != state.revision { return Err("stale configuration revision".into()); }
                if !self.runtime_available && !origin.local { return Err("only an authenticated local operator may apply next-boot recovery".into()); }
                if self.phase != Phase::Stable || state.pending != 0 || (self.error.is_some() && !(self.validation_error && origin.local)) {
                    return Err("configuration transition or unresolved storage outcome pending; inspect config show".into());
                }
                let mut candidate = self.desired.clone();
                for (component, bytes) in replacements { candidate.0[component] = bytes; }
                self.validate_candidate(&candidate)?;
                if self.runtime_available && network_busy && self.transport_changes(&candidate) { return Err("configuration busy: application endpoint fencing is unavailable; no change persisted".into()); }
                let mut command=action(config::APPLY,revision);
                command.push(if !self.runtime_available {3} else if origin.local {2} else {1});
                command.extend_from_slice(&origin.session.to_le_bytes());candidate.encode(&mut command);
                self.desired=candidate;
                self.apply_expected=Some(state.next);
                self.phase=Phase::UnknownApply;
                self.deadline=None;
                let result=store.call(&command).and_then(|info| {
                    if info.state.is_none_or(|actual|actual.good!=state.next || actual.pending!=0) || info.deadline.is_some() || info.snapshot.as_ref()!=Some(&self.desired) {
                        return Err("immediate selector response differs".into());
                    }
                    self.absorb(info)
                });
                if let Err(error)=result {
                    self.error=Some(format!("UNKNOWN immediate apply durability: {error}"));
                    return Err("immediate apply outcome UNKNOWN; new authentication and network admission fenced; inspect config show or recover locally; no success claimed".into());
                }
                self.good=self.desired.clone();
                self.phase=if self.runtime_available {Phase::Apply} else {Phase::Stable};
                self.error=None;self.validation_error=false;
                self.remember_transport_reply(origin);
                if renamed {
                    return Ok(if self.runtime_available {
                        "Computer name saved. Applying now.\n"
                    } else {
                        "Computer name saved for next boot.\n"
                    }.into());
                }
                let notice = if migrated {
                    "net-access had no policy; the interactive default is installed\n"
                } else {
                    ""
                };
                if !self.runtime_available {
                    return Ok(format!(
                        "{notice}configuration {} saved. Takes effect at the next boot.\n",
                        state.next
                    ));
                }
                // The selector is durable. Only applied() can report activation.
                Ok(format!(
                    "{notice}configuration {} immediate apply committed. Applying now without automatic rollback.\n",
                    state.next
                ))
            }
            Request::Confirm(id) => {
                if !matches!(self.phase, Phase::Trial | Phase::NextBoot)
                    || state.pending != id
                    || id == 0
                    || self.deadline.is_none_or(|d| now >= d)
                {
                    return Err("no live matching candidate to confirm".into());
                }
                if !origin.local && (!self.runtime_available || origin.generation != id) {
                    return Err("confirmation requires a NEW authenticated session established under the candidate generation".into());
                }
                let mut command = action(config::CONFIRM, state.revision);
                command.extend_from_slice(&id.to_le_bytes());
                command.push(if !self.runtime_available {
                    3
                } else if origin.local {
                    2
                } else {
                    1
                });
                command.extend_from_slice(&origin.session.to_le_bytes());
                match store.call(&command) {
                    Ok(info) => {
                        self.absorb(info)?;
                        self.good = if self.runtime_available {
                            self.active.clone()
                        } else {
                            self.desired.clone()
                        };
                        self.phase = Phase::Stable;
                        self.error = None;
                        Ok(format!(
                            "configuration {id} confirmed durably basis={}{}\n",
                            if !self.runtime_available {
                                "local-next-boot"
                            } else if origin.local {
                                "local-operator"
                            } else {
                                "new-candidate-ssh-session"
                            },
                            if self.runtime_available {
                                ""
                            } else {
                                "; observed runtime unavailable; ordinary reboot required"
                            }
                        ))
                    }
                    Err(error) => {
                        self.phase = Phase::UnknownConfirm;
                        self.error = Some(format!("UNKNOWN confirmation durability: {error}"));
                        Err("confirmation outcome UNKNOWN; retaining the proven candidate path and keys pending selector reconciliation; no confirmation claimed".into())
                    }
                }
            }
            Request::Rollback(id) => {
                if state.pending != id || id == 0 {
                    return Err("rollback only cancels the exact current pending trial; reapplying older credentials requires a new explicit apply".into());
                }
                let mut command = action(config::ROLLBACK, state.revision);
                command.extend_from_slice(&id.to_le_bytes());
                match store.call(&command) {
                    Ok(info) => {
                        self.absorb(info)?;
                        self.phase = if self.runtime_available {
                            Phase::Restore
                        } else {
                            Phase::Stable
                        };
                        if !self.validation_error {
                            self.error = None;
                        }
                        self.remember_transport_reply(origin);
                        Ok(if self.runtime_available {
                            "configuration rollback persisted; restoring known-good runtime\n"
                                .into()
                        } else {
                            "configuration pending selection cancelled; runtime remains unavailable\n".into()
                        })
                    }
                    Err(error) => {
                        self.phase = if self.runtime_available {
                            Phase::Restore
                        } else {
                            Phase::Stable
                        };
                        self.error = Some(format!("rollback persistence UNKNOWN: {error}"));
                        Err("rollback persistence UNKNOWN; restoring cached known-good runtime; inspect config show".into())
                    }
                }
            }
            _ => Err("unsupported configuration request".into()),
        }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn tick(&mut self, store: &mut dyn Store, now: u64) {
        if self.admission_blocked {
            return;
        }
        if matches!(self.phase, Phase::UnknownConfirm | Phase::UnknownApply) {
            let _ = self.reconcile(store);
            return;
        }
        if self.phase == Phase::Stable && self.error.is_some() && !self.validation_error {
            let _ = self.reconcile(store);
            if let Some(state) = self.state.filter(|s| s.pending != 0) {
                let mut command = action(config::ROLLBACK, state.revision);
                command.extend_from_slice(&state.pending.to_le_bytes());
                if let Ok(info) = store.call(&command)
                    && self.absorb(info).is_ok() {
                        self.error = None;
                    }
            }
            return;
        }
        if !matches!(self.phase, Phase::Drain | Phase::Trial | Phase::NextBoot)
            || self.deadline.is_none_or(|d| now < d)
        {
            return;
        }
        // No confirmation was requested. Reverting this provisional transport is
        // authorized by the original trial; it is not undoing a revocation.
        let _ = self.reconcile(store);
        if self.phase == Phase::Restore {
            return;
        }
        if let Some(state) = self.state {
            let mut command = action(config::ROLLBACK, state.revision);
            command.extend_from_slice(&state.pending.to_le_bytes());
            match store.call(&command) {
                Ok(info) => {
                    let _ = self.absorb(info);
                    if !self.validation_error {
                        self.error = None;
                    }
                }
                Err(error) => {
                    self.error = Some(format!(
                        "rollback persistence UNKNOWN: {error}; restoring cached known-good runtime"
                    ));
                }
            }
        }
        self.phase = if self.runtime_available {
            Phase::Restore
        } else {
            Phase::Stable
        };
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn target(&self) -> Option<(u64, &Snapshot)> {
        let target = match self.phase {
            Phase::Apply => Some((self.state?.good, &self.desired)),
            Phase::Drain => Some((self.state?.pending, &self.desired)),
            Phase::Restore => Some((self.state?.good, &self.good)),
            _ => None,
        };
        target.filter(|(_, snapshot)| self.validate_transport(snapshot).is_ok())
    }
    /// A candidate may fail once and request its known-good restore. A failed
    /// restore is terminal for live configuration: retrying it cannot establish
    /// availability, and must not repeatedly mutate storage or flood the log.
    /// Returns true only when the caller should report a new failure state.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn activation_failed(&mut self, store: &mut dyn Store, now: u64, reason: &str) -> bool {
        if self.admission_blocked {
            return false;
        }
        match self.phase {
            Phase::Apply => {
                self.runtime_available=false;self.active_id=0;self.admission_blocked=true;
                self.phase=Phase::Stable;self.deadline=None;
                self.error=Some(format!("immediate configuration runtime activation failed: {reason}; durable selection retained; live configuration frozen; inspect locally and reboot; old authority was not restored"));
                true
            }
            Phase::Drain => {
                let pending = self.state.map_or(0, |state| state.pending);
                let outcome = self.request(
                    store,
                    Origin { session: 0, generation: 0, local: true },
                    Request::Rollback(pending),
                    now,
                    false,
                );
                // Restore the cached known-good runtime even when persistence
                // is unknown. Preserve that uncertainty for operator inspection.
                self.phase = Phase::Restore;
                self.error = Some(match outcome {
                    Ok(_) => reason.into(),
                    Err(error) => format!("{reason}; {error}"),
                });
                true
            }
            Phase::Restore => {
                let previous = self.error.take();
                self.runtime_available = false;
                self.active_id = 0;
                self.admission_blocked = true;
                self.phase = Phase::Stable;
                self.deadline = None;
                self.error = Some(format!("known-good runtime restore failed: {reason}{}; live configuration frozen; inspect locally and reboot into the stored known-good selection",previous.map_or(String::new(), |error| format!("; previous outcome: {error}"))));
                true
            }
            _ => false,
        }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn applied(&mut self, id: u64) {
        if self.phase == Phase::Apply {
            self.active_id=id;self.set_active(self.desired.clone());self.good=self.desired.clone();
            self.phase=Phase::Stable;self.deadline=None;self.apply_expected=None;
        } else if self.phase == Phase::Drain {
            self.active_id = id;
            self.set_active(self.desired.clone());
            self.phase = Phase::Trial;
        } else if self.phase == Phase::Restore {
            self.active_id = id;
            self.set_active(self.good.clone());
            self.phase = Phase::Stable;
            self.deadline = None;
        }
    }
}

/// The answer of a build without the policy engine: absent is valid, as
/// everywhere, and any policy is refused, since nothing here can check one.
// Not compiled for ABSD, and placed after everything that is, so that the
// ABSD programs keep their bytes; host tests run it directly.
#[cfg(not(target_os = "absd"))]
fn unchecked_net_access_error(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        None
    } else {
        Some("net-access: this build has no policy engine and accepts no policy".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn a_timed_out_configuration_exchange_is_settled_not_left_fenced() {
        use std::cell::RefCell;
        // In time: no reconcile.
        let calls = RefCell::new(Vec::new());
        let got = settled_exchange(
            |t| { calls.borrow_mut().push(("request", t)); Ok((0, b"ok".to_vec())) },
            |t| { calls.borrow_mut().push(("reconcile", t)); Err(-22) },
        );
        assert_eq!(got, Ok((0, b"ok".to_vec())));
        assert_eq!(*calls.borrow(), [("request", EXCHANGE_TICKS)]);
        // Timed out: the same saved exchange is reconciled, and its reply is the answer.
        calls.borrow_mut().clear();
        let got = settled_exchange(
            |t| { calls.borrow_mut().push(("request", t)); Err(TIMEOUT) },
            |t| { calls.borrow_mut().push(("reconcile", t)); Ok((0, b"late".to_vec())) },
        );
        assert_eq!(got, Ok((0, b"late".to_vec())));
        assert_eq!(*calls.borrow(), [("request", EXCHANGE_TICKS), ("reconcile", EXCHANGE_TICKS)]);
        // Reconcile refused: reported, naming both.
        let got = settled_exchange(|_| Err(TIMEOUT), |_| Err(-116));
        assert_eq!(got, Err("configuration channel: timed out, then reconcile refused -116".into()));
        // Any other refusal: no reconcile, the old text.
        let got = settled_exchange(|_| Err(-116), |_| panic!("not a timeout"));
        assert_eq!(got, Err("configuration channel: -116".into()));
        assert_eq!(EXCHANGE_TICKS, 5000);
    }
    // The body of `net_access_error` in a build without the policy engine
    // (the plain Linux sshd, which scripts/check-all.sh builds).
    #[test]
    fn a_build_without_the_policy_engine_refuses_every_policy() {
        assert_eq!(unchecked_net_access_error(b""), None);
        let error = "net-access: this build has no policy engine and accepts no policy";
        let policies: [&[u8]; 4] = [b"\n", b"#\n", b"allow example.org 443\n", b"\0"];
        for policy in policies {
            assert_eq!(unchecked_net_access_error(policy).as_deref(), Some(error));
        }
    }
    fn snapshot() -> Snapshot {
        let key = base64::engine::general_purpose::STANDARD.encode(keys::public_blob(&[7; 32]));
        Snapshot::ssh([
            b"address 10.0.2.15\nnetmask 255.255.255.0\n".to_vec(),
            b"port 22\n".to_vec(),
            format!("ssh-ed25519 {key}\n").into_bytes(),
            b"absd\n".to_vec(),
        ])
    }
    #[test]
    fn the_active_policy_is_the_stored_policy_whatever_the_lease_does() {
        // The owner has no way to hold a policy that differs from the
        // stored one: a DHCP machine's default says `resolver dhcp`, and
        // the resolver is taken from the engine's binding where a command
        // starts (appnet_session::policy_of). Acquire, renew and expiry
        // never reach this owner, so an Apply cannot undo what they did.
        let default = absd_net::appnet::interactive_default_dhcp();
        let mut legacy = snapshot();
        legacy.0[0] = b"address dhcp\n".to_vec();
        legacy.0[NET_ACCESS] = default.as_bytes().to_vec();
        let mut memory = Memory::new();
        memory.good = legacy.clone();
        memory.candidate = legacy.clone();
        let owner = Owner::open_machine(&mut memory, legacy, false, default.as_bytes());
        assert_eq!(owner.net_access(), default.as_bytes());
        assert_eq!(owner.net_access(), &owner.good.0[NET_ACCESS][..]);
        assert_eq!(owner.net_access(), &owner.desired.0[NET_ACCESS][..]);
        assert_eq!(owner.net_access_epoch, 0);
        for lease in [None, Some([10, 0, 2, 3]), Some([192, 0, 2, 53]), None] {
            let (policy, note) = crate::appnet_session::policy_of(owner.net_access(), lease);
            assert_eq!(note, "");
            assert_eq!(policy.resolver().map(|resolver| resolver.ip), lease);
        }
    }

    struct Memory {
        state: State,
        good: Snapshot,
        candidate: Snapshot,
        deadline: Option<u64>,
        lose_confirm: bool,
        lose_apply: bool,
        unreadable: bool,
        calls: usize,
    }
    impl Memory {
        fn new() -> Self {
            Self {
                state: State {
                    revision: 2,
                    good: 1,
                    previous: 0,
                    pending: 0,
                    next: 2,
                },
                good: snapshot(),
                candidate: snapshot(),
                deadline: None,
                lose_confirm: false,
                lose_apply: false,
                unreadable: false,
                calls: 0,
            }
        }
        fn info(&self) -> Info {
            Info {
                state: Some(self.state),
                deadline: self.deadline,
                snapshot: Some(if self.state.pending == 0 {
                    self.good.clone()
                } else {
                    self.candidate.clone()
                }),
            }
        }
    }
    impl Store for Memory {
        fn call(&mut self, bytes: &[u8]) -> Result<Info, String> {
            self.calls += 1;
            if self.unreadable {
                return Err("storage unavailable".into());
            }
            let mut r = Reader(bytes);
            let op = r.u8().unwrap();
            if op == config::GET {
                return Ok(self.info());
            }
            let revision = r.u64().unwrap();
            if revision != self.state.revision {
                return Err("stale revision".into());
            }
            match op {
                config::TRY => {
                    let seconds = r.u16().unwrap();
                    self.candidate = Snapshot::decode(&mut r).unwrap();
                    self.deadline = Some(u64::from(seconds) * 1000);
                    self.state.pending = self.state.next;
                    self.state.next += 1;
                    self.state.revision += 2;
                }
                6 => {
                    assert!(matches!(r.u8(),Some(1..=3)));assert!(r.u64().is_some());
                    self.candidate=Snapshot::decode(&mut r).unwrap();self.good=self.candidate.clone();
                    self.state.previous=self.state.good;self.state.good=self.state.next;self.state.next+=1;self.state.revision+=2;self.state.pending=0;self.deadline=None;
                    if core::mem::take(&mut self.lose_apply){return Err("apply acknowledgment lost".into());}
                }
                config::CONFIRM => {
                    assert_eq!(r.u64(), Some(self.state.pending));
                    self.state.previous = self.state.good;
                    self.state.good = self.state.pending;
                    self.state.pending = 0;
                    self.state.revision += 1;
                    self.good = self.candidate.clone();
                    self.deadline = None;
                    if core::mem::take(&mut self.lose_confirm) {
                        return Err("confirmation acknowledgement lost".into());
                    }
                }
                config::ROLLBACK => {
                    assert_eq!(r.u64(), Some(self.state.pending));
                    self.state.pending = 0;
                    self.state.revision += 1;
                    self.deadline = None;
                }
                _ => panic!("unexpected request"),
            }
            Ok(self.info())
        }
    }
    fn origin(generation: u64, local: bool) -> Origin {
        Origin {
            session: 11,
            generation,
            local,
        }
    }
    fn trial(owner: &mut Owner, store: &mut Memory) {
        owner
            .request(
                store,
                origin(1, false),
                Request::Try {
                    revision: 2,
                    component: 0,
                    seconds: 5,
                    bytes: b"address 10.0.2.17\nnetmask 255.255.255.0\n".to_vec(),
                },
                0,
                false,
            )
            .unwrap();
        owner.applied(2);
    }
    fn apply_request(component:usize, bytes:Vec<u8>)->Request {
        let mut wire=vec![5];wire.extend_from_slice(&2u64.to_le_bytes());wire.push(component as u8);wire.extend_from_slice(&(bytes.len() as u16).to_le_bytes());wire.extend_from_slice(&bytes);Request::decode(&wire).expect("explicit APPLY codec")
    }
    #[test]
    fn migration_uses_current_network() {
        let mut memory = Memory::new();
        let profile = Some(absd_net::appnet::QEMU_USER_RESOLVER);
        let mut owner = Owner::open_network_machine(&mut memory, snapshot(), false, profile);
        assert!(owner.desired.0[NET_ACCESS].is_empty());
        let fixed = owner.desired.0[0].clone();
        owner.desired.0[0] = b"address dhcp\n".to_vec();
        assert_eq!(owner.migration(NET_ACCESS).unwrap()[0].1, absd_net::appnet::interactive_default_dhcp().into_bytes());
        owner.desired.0[0] = fixed;
        assert_eq!(owner.migration(NET_ACCESS).unwrap()[0].1, absd_net::appnet::interactive_default(profile).into_bytes());
    }

    #[test]
    fn immediate_apply_has_no_trial_and_never_restores_revoked_authority() {
        let mut store=Memory::new();let mut owner=Owner::open(&mut store,snapshot());let old=owner.active.clone();
        let request=apply_request(2, snapshot().0[2].clone());
        let reply=owner.request(&mut store,origin(1,false),request,0,false).unwrap();
        assert!(reply.contains("immediate"));assert_eq!(owner.state.unwrap().pending,0);assert_eq!(owner.deadline,None);
        assert_eq!(owner.active,old);assert_eq!(owner.active_id,1);assert_eq!(format!("{:?}",owner.phase),"Apply");
        assert!(!owner.ssh_admission());assert!(!owner.new_network_admission());assert_eq!(owner.target().unwrap().0,2);
        owner.tick(&mut store,u64::MAX);assert_eq!(format!("{:?}",owner.phase),"Apply");
        assert!(owner.activation_failed(&mut store,1,"policy install failed"));assert!(owner.admission_blocked);assert!(!owner.runtime_available);assert!(owner.target().is_none());assert_eq!(store.state.good,2);assert_eq!(store.state.pending,0);
        assert!(!owner.activation_failed(&mut store,2,"again"));
    }
    #[test]
    fn immediate_apply_lost_ack_fences_until_selector_proves_effect() {
        let mut store=Memory::new();let mut owner=Owner::open(&mut store,snapshot());store.lose_apply=true;
        assert!(owner.request(&mut store,origin(1,false),apply_request(1,b"port 22\nmax-auth-tries 3\n".to_vec()),0,false).unwrap_err().contains("UNKNOWN"));
        assert_eq!(owner.active_id,1);assert!(!owner.ssh_admission());assert!(!owner.new_network_admission());assert_eq!(format!("{:?}",owner.phase),"UnknownApply");
        let calls=store.calls;assert!(owner.request(&mut store,origin(1,false),Request::Confirm(2),1,false).is_err());assert_eq!(store.calls,calls);
        store.unreadable=true;owner.tick(&mut store,u64::MAX);assert_eq!(format!("{:?}",owner.phase),"UnknownApply");assert_eq!(owner.active_id,1);
        store.unreadable=false;owner.tick(&mut store,u64::MAX);assert_eq!(format!("{:?}",owner.phase),"Apply");assert_eq!(owner.active_id,1);assert_eq!(owner.target().unwrap().0,2);
        owner.applied(2);assert_eq!(owner.phase,Phase::Stable);assert!(owner.ssh_admission());assert_eq!(owner.active,owner.desired);assert_eq!(owner.active_id,2);
    }
    #[test]
    fn immediate_apply_before_commit_failure_reconciles_old_and_local_recovery_has_no_live_claim() {
        let mut store=Memory::new();let mut owner=Owner::open(&mut store,snapshot());store.unreadable=true;
        assert!(owner.request(&mut store,origin(1,false),apply_request(2,snapshot().0[2].clone()),0,false).is_err());
        store.unreadable=false;owner.tick(&mut store,1);assert_eq!(owner.phase,Phase::Stable);assert_eq!(owner.active_id,1);assert!(owner.target().is_none());
        owner.runtime_available=false;owner.active_id=0;
        assert!(owner.request(&mut store,origin(1,false),apply_request(2,snapshot().0[2].clone()),0,false).is_err());
        let reply=owner.request(&mut store,origin(1,true),apply_request(2,snapshot().0[2].clone()),0,false).unwrap();
        assert_eq!(
            reply,
            "configuration 2 saved. Takes effect at the next boot.\n"
        );
        let shown = owner.show(None, 0);
        assert!(
            shown.contains("Local console only") && !shown.contains("local-maintenance"),
            "{shown}"
        );
        assert_eq!(owner.phase, Phase::Stable);
        assert_eq!(owner.active_id, 0);
        assert!(!owner.runtime_available);
        assert!(owner.target().is_none());
        assert_eq!(store.state.good, 2);
        assert_eq!(store.state.pending, 0);
    }
    #[test]
    fn immediate_apply_capacity_policy_preserves_transport_and_unknown_foreign_selector_stays_fenced() {
        let mut store=Memory::new();let mut owner=Owner::open(&mut store,snapshot());store.lose_apply=true;
        assert!(owner.request(&mut store,origin(1,false),apply_request(1,b"max-connections 2\n".to_vec()),0,true).is_err());
        assert!(!owner.transport_changes(&owner.desired));
        store.state.good=3;
        owner.tick(&mut store,1);assert_eq!(owner.phase,Phase::UnknownApply);assert_eq!(owner.active_id,1);assert!(!owner.ssh_admission());assert!(!owner.new_network_admission());
    }
    #[test]
    fn private_filter_refuses_transport_changes_before_storage() {
        let mut store = Memory::new();
        store.good.0[0] = b"address 10.0.2.15\nnetmask 255.255.255.0\ngateway 10.0.2.2\n".to_vec();
        let mut owner = Owner::open(&mut store, snapshot()).with_private_filter(true);
        let calls = store.calls;
        let revision = store.state.revision;
        let origin = origin(1, false);
        let refused = owner.request(
            &mut store,
            origin,
            Request::Try { revision, component: 1, seconds: 30, bytes: b"port 2222\n".to_vec() },
            0,
            false,
        );
        assert!(refused.unwrap_err().contains("qemu-private-v1"));
        let refused = owner.request(
            &mut store,
            origin,
            apply_request(0, b"address 10.0.2.16\nnetmask 255.255.255.0\ngateway 10.0.2.2\n".to_vec()),
            0,
            false,
        );
        assert!(refused.unwrap_err().contains("qemu-private-v1"));
        assert_eq!(store.calls, calls);
        assert!(owner.ssh_admission());
        assert!(owner.request(
            &mut store, origin, apply_request(1, b"port 22\nmax-connections 2\n".to_vec()), 0, false,
        ).is_ok());
    }
    #[test]
    fn immediate_local_apply_repairs_two_invalid_components_together() {
        let mut store = Memory::new();
        store.good.0[0] = b"address invalid\n".to_vec();
        store.good.0[1] = b"port invalid\n".to_vec();
        let mut owner = Owner::open(&mut store, snapshot());
        owner.runtime_available = false;
        let before = store.state;
        let calls = store.calls;
        let replacements = [(0, snapshot().0[0].clone()), (1, snapshot().0[1].clone())];
        for (component, bytes) in &replacements {
            assert!(owner.request(&mut store, origin(0, true), apply_request(*component, bytes.clone()), 0, false).is_err());
            assert_eq!(store.calls, calls);
            assert_eq!(store.state, before);
        }
        let mut wire = vec![5]; wire.extend_from_slice(&before.revision.to_le_bytes());
        for (component, bytes) in replacements {
            wire.push(component as u8); wire.extend_from_slice(&(bytes.len() as u16).to_le_bytes()); wire.extend_from_slice(&bytes);
        }
        let request = Request::decode(&wire).expect("one bounded multi-component Apply");
        owner.request(&mut store, origin(0, true), request, 0, false).unwrap();
        assert_eq!(store.calls, calls + 1);
        assert_eq!(store.state.good, before.next);
        assert_eq!(store.state.pending, 0);
        assert_eq!(store.good, snapshot());
        assert!(!owner.runtime_available);
        assert_eq!(owner.active_id, 0);
    }

    #[test]
    fn immediate_local_apply_repairs_invalid_stored_policy_for_next_boot_only() {
        let mut store=Memory::new();store.good.0[1]=b"port invalid\n".to_vec();
        let mut owner=Owner::open(&mut store,snapshot());owner.runtime_available=false;
        assert!(owner.validation_error);assert_eq!(owner.active_id,0);
        owner.request(&mut store,origin(0,true),apply_request(1,b"port 22\n".to_vec()),0,false).unwrap();
        assert_eq!(store.state.pending,0);assert_eq!(store.state.good,2);assert_eq!(owner.active_id,0);assert!(!owner.runtime_available);assert!(owner.target().is_none());
    }

    #[test]
    fn multi_apply_rejects_forged_collections_stale_invalid_and_busy_before_effects() {
        let mut store=Memory::new();let mut owner=Owner::open(&mut store,snapshot());
        let before=store.state;let desired=owner.desired.clone();let calls=store.calls;
        for replacements in [vec![],vec![(4,vec![1])],vec![(usize::MAX,vec![1])],vec![(0,vec![])],
                             vec![(0,vec![1;4097])],vec![(0,vec![1]),(0,vec![2])],vec![(0,vec![1]);5],
                             vec![(0,snapshot().0[0].clone()),(1,b"port invalid\n".to_vec())]] {
            assert!(owner.request(&mut store,origin(1,false),Request::Apply{revision:2,replacements},0,false).is_err());
            assert_eq!(store.calls,calls);assert_eq!(store.state,before);assert_eq!(owner.desired,desired);
        }
        let replacements=vec![(0,b"address 10.0.2.17\nnetmask 255.255.255.0\n".to_vec()),(1,b"port 2201\n".to_vec())];
        assert!(owner.request(&mut store,origin(1,false),Request::Apply{revision:1,replacements:replacements.clone()},0,false).is_err());
        assert!(owner.request(&mut store,origin(1,false),Request::Apply{revision:2,replacements},0,true).is_err());
        assert_eq!(store.calls,calls);assert_eq!(store.state,before);assert_eq!(owner.desired,desired);
    }
    #[test]
    fn old_session_and_stale_requests_cannot_confirm_new_path_but_new_auth_can() {
        let mut store = Memory::new();
        let mut owner = Owner::open(&mut store, snapshot());
        trial(&mut owner, &mut store);
        assert!(
            owner
                .request(&mut store, origin(1, false), Request::Confirm(2), 10, false)
                .is_err()
        );
        assert_eq!(store.state.pending, 2);
        assert!(
            owner
                .request(&mut store, origin(2, false), Request::Confirm(1), 10, false)
                .is_err()
        );
        assert!(
            owner
                .request(&mut store, origin(2, false), Request::Confirm(2), 10, false)
                .unwrap()
                .contains("confirmed durably")
        );
        assert_eq!(owner.phase, Phase::Stable);
        assert_eq!(store.state.good, 2);
        assert!(
            owner
                .request(
                    &mut store,
                    origin(2, false),
                    Request::Rollback(1),
                    10,
                    false
                )
                .is_err()
        );
    }
    #[test]
    fn requester_loss_without_confirmation_reverts_on_monotonic_deadline() {
        let mut store = Memory::new();
        let mut owner = Owner::open(&mut store, snapshot());
        trial(&mut owner, &mut store);
        // The initiating Origin has no lifetime ownership of this timer. No
        // connection, client activity or wall-clock input is consulted here.
        owner.tick(&mut store, 4999);
        assert_eq!(owner.phase, Phase::Trial);
        owner.tick(&mut store, 5000);
        assert_eq!(owner.phase, Phase::Restore);
        owner.applied(1);
        assert_eq!(owner.active.0[0], snapshot().0[0]);
        assert_eq!(store.state.pending, 0);
    }
    #[test]
    fn restore_refuses_new_trial_and_confirmation_without_store_effects() {
        let mut store = Memory::new();
        let mut owner = Owner::open(&mut store, snapshot());
        trial(&mut owner, &mut store);
        owner.tick(&mut store, 5000);
        assert_eq!(owner.phase, Phase::Restore);
        let calls = store.calls;
        for request in [
            Request::Try {
                revision: store.state.revision,
                component: 0,
                seconds: 5,
                bytes: snapshot().0[0].clone(),
            },
            Request::Confirm(2),
        ] {
            assert!(owner.request(&mut store, origin(2, false), request, 5000, false).is_err());
            assert_eq!(store.calls, calls);
        }
    }
    #[test]
    fn authorization_trials_are_refused_before_any_store_effect() {
        for local in [false, true] {
            let mut store = Memory::new();
            let mut owner = Owner::open(&mut store, snapshot());
            let calls = store.calls;
            let revision = store.state.revision;
            let result = owner.request(&mut store, origin(1, local), Request::Try {
                revision,
                component: 2,
                seconds: 5,
                bytes: snapshot().0[2].clone(),
            }, 0, false);
            assert!(result.unwrap_err().contains("authorization"));
            assert_eq!(store.calls, calls);
            assert_eq!(store.state.pending, 0);
        }
    }
    #[test]
    fn hostname_trials_are_refused_before_any_store_effect() {
        let mut outcomes = Vec::new();
        for local in [false, true] {
            let mut store = Memory::new();
            let mut owner = Owner::open(&mut store, snapshot());
            let calls = store.calls;
            let selector = store.state;
            let observed = owner.state;
            let desired = owner.desired.clone();
            let result = owner.request(&mut store, origin(1, local), Request::Try {
                revision: selector.revision, component: 3, seconds: 5,
                bytes: b"new-host\n".to_vec(),
            }, 0, false);
            outcomes.push((local, result, store.calls - calls, store.state == selector,
                           owner.state == observed, owner.desired == desired, owner.phase));
        }
        for (local, result, calls, selector_unchanged, observed_unchanged, desired_unchanged, phase) in &outcomes {
            assert!(result.as_ref().is_err_and(|error| error.contains("hostname") && error.contains("immediate apply")),
                    "hostname trial accepted or wrong refusal for local={local}: {outcomes:?}");
            assert_eq!(*calls, 0);
            assert!(*selector_unchanged && *observed_unchanged && *desired_unchanged);
            assert_eq!(*phase, Phase::Stable);
        }
    }
    #[test]
    fn hostname_immediate_apply_remains_available_to_remote_and_local_origins() {
        for local in [false, true] {
            let mut store = Memory::new();
            let mut owner = Owner::open(&mut store, snapshot());
            let calls = store.calls;
            let reply = owner.request(&mut store, origin(1, local),
                apply_request(3, b"new-host\n".to_vec()), 0, false).unwrap();
            assert!(
                reply.contains("Applying now") && !reply.contains("next boot"),
                "{reply}"
            );
            assert_eq!(store.calls, calls + 1);
            assert_eq!(store.state.pending, 0);
            assert_eq!(store.state.good, 2);
            assert_eq!(owner.deadline, None);
            assert_eq!(owner.phase, Phase::Apply);
            assert_eq!(owner.active.0[3], b"absd\n");
            owner.applied(2);
            assert_eq!(owner.phase, Phase::Stable);
            assert_eq!(owner.active.0[3], b"new-host\n");
        }
    }
    #[test]
    fn ssh_trials_change_transport_without_provisional_authentication_policy() {
        let mut store = Memory::new();
        let mut owner = Owner::open(&mut store, snapshot());
        let calls = store.calls;
        for bytes in [b"port 2201\nlogin-grace-time 60\n".as_slice(), b"max-auth-tries 8\n", b"idle-timeout 3600\n", b"max-connections 3\n"] {
            assert!(owner.request(&mut store, origin(1, false), Request::Try {
                revision: 2, component: 1, seconds: 5, bytes: bytes.to_vec(),
            }, 0, false).unwrap_err().contains("authentication policy"));
            assert_eq!(store.calls, calls);
        }
        owner.request(&mut store, origin(1, false), Request::Try {
            revision: 2, component: 1, seconds: 5, bytes: b"port 2201\n".to_vec(),
        }, 0, false).unwrap();
        assert_eq!(owner.phase, Phase::Drain);
    }
    #[test]
    fn terminal_activation_failure_ends_listener_draining() {
        for immediate in [true, false] {
            let mut store = Memory::new();
            let mut owner = Owner::open(&mut store, snapshot());
            let bytes = b"address 10.0.2.17\nnetmask 255.255.255.0\n".to_vec();
            let request = if immediate {
                apply_request(0, bytes)
            } else {
                Request::Try {
                    revision: 2,
                    component: 0,
                    seconds: 5,
                    bytes,
                }
            };
            owner.request(&mut store, origin(1, false), request, 0, false).unwrap();
            assert!(owner.transport_changes(owner.target().unwrap().1));
            assert!(!owner.transport_draining(false));
            // The live owner latches retirement before trying the new listener.
            assert!(owner.transport_draining(true));
            assert!(owner.activation_failed(&mut store, 1, "candidate listener failed"));
            if !immediate {
                assert_eq!(owner.phase, Phase::Restore);
                assert!(owner.transport_draining(true));
                assert!(owner.activation_failed(&mut store, 2, "restore listener failed"));
            }
            assert_eq!(owner.phase, Phase::Stable);
            assert!(!owner.runtime_available);
            assert!(!owner.ssh_admission());
            assert!(owner.target().is_none());
            assert!(!owner.transport_draining(true),
                    "terminal failure still classified as draining (immediate={immediate})");
        }
    }

    #[test]
    fn failed_restore_freezes_runtime_after_one_rollback_without_retry_or_mutation() {
        let mut store = Memory::new();
        let mut owner = Owner::open(&mut store, snapshot());
        trial(&mut owner, &mut store);
        owner.phase = Phase::Drain;
        assert!(owner.activation_failed(&mut store, 1, "candidate listener failed"));
        assert_eq!(store.state.pending, 0);
        assert_eq!(owner.phase, Phase::Restore);
        let calls = store.calls;
        assert!(owner.activation_failed(&mut store, 2, "restore listener failed"));
        assert!(!owner.runtime_available);
        assert!(owner.admission_blocked);
        assert_eq!(owner.active_id, 0);
        assert!(owner.target().is_none());
        assert!(!owner.new_network_admission());
        for now in [3, 5000, 999999] {
            assert!(!owner.activation_failed(&mut store, now, "same failure"));
            owner.tick(&mut store, now);
            assert_eq!(store.calls, calls);
        }
        for request in [
            Request::Try {
                revision: store.state.revision,
                component: 0,
                seconds: 5,
                bytes: snapshot().0[0].clone(),
            },
            Request::Confirm(2),
            Request::Rollback(2),
        ] {
            assert!(owner.request(&mut store, origin(2, true), request, 3, false).is_err());
            assert_eq!(store.calls, calls);
        }
        let show = owner.request(&mut store, origin(1, true), Request::Show(None), 3, false).unwrap();
        assert!(show.contains("observed-active=unavailable"));
        assert!(show.contains("restore listener failed"));
        assert_eq!(store.calls, calls);
    }
    #[test]
    fn show_and_check_leave_application_admission_open() {
        // #225 wire failure on merge54: a read-only request must not move the
        // owner out of the phase that admits application networking.
        let mut store = Memory::new();
        let mut owner = Owner::open(&mut store, snapshot());
        owner.runtime_available = true;
        assert_eq!(owner.phase, Phase::Stable);
        assert!(owner.new_network_admission());
        owner.request(&mut store, origin(1, true), Request::Show(None), 3, false).unwrap();
        owner.request(&mut store, origin(1, true), Request::Show(Some(1)), 4, true).unwrap();
        owner.request(&mut store, origin(1, true), Request::Check { component: 0, bytes: snapshot().0[0].clone() }, 5, true).unwrap();
        assert_eq!(owner.phase, Phase::Stable);
        assert!(owner.new_network_admission());
    }
    /// #225 merge54 run 3 (`config show ... fenced=True`): a deterministic
    /// reproduction through the real configuration owner, the real issuer and
    /// the exact decision functions sshd's main loop uses. Configuration
    /// inspection does not take part in the change lifecycle: a live grant of
    /// another session survives show and check for three drain periods, while
    /// a mutating request (the positive control) drains and fences it.
    #[test]
    fn config_inspection_never_retires_an_unrelated_grant() {
        use crate::appnet_session::{self as an, Channel, Issuer, Lease, Nic, DRAIN_MS, administrative_drain, configuration_holds};
        use absd_net::appnet::{Context, Policy};
        use absd_net::{datagram, stream};
        use std::{cell::RefCell, rc::Rc};
        /// (writers, request bytes, reply bytes)
        type Pipes = (u64, Vec<u8>, Vec<u8>);
        type Shared = Rc<RefCell<Issuer<Chan, (), ()>>>;
        #[derive(Clone)]
        struct Chan(Rc<RefCell<Pipes>>);
        impl Channel for Chan {
            fn requests(&self) -> Result<(u64, u64), i64> { let c = self.0.borrow(); Ok((c.1.len() as u64, c.0)) }
            fn read(&mut self, b: &mut [u8]) -> Result<usize, i64> { let mut c = self.0.borrow_mut(); let n = b.len().min(c.1.len()); b[..n].copy_from_slice(&c.1[..n]); c.1.drain(..n); Ok(n) }
            fn write(&mut self, b: &[u8]) -> Result<usize, i64> { self.0.borrow_mut().2.extend_from_slice(b); Ok(b.len()) }
        }
        #[derive(Default)]
        struct Engine { live: usize }
        impl Nic for Engine {
            type Stream = ();
            type Datagram = ();
            fn grant(&mut self, _: datagram::Address, _: u64) -> Result<(), stream::Error> { self.live += 1; Ok(()) }
            fn request(&mut self, _: &mut (), i: &[u8], r: &mut [u8; datagram::MAX_MESSAGE]) -> usize { r[..12].copy_from_slice(&i[..12]); 12 }
            fn revoke(&mut self, _: &mut ()) { self.live -= 1; }
            fn bind(&mut self, _: u16, _: datagram::Address) -> Result<(), datagram::Error> { Err(datagram::Error::Again) }
            fn send(&mut self, _: (), _: datagram::Address, _: &[u8]) -> Result<(), datagram::Error> { Ok(()) }
            fn receive(&mut self, _: (), _: &mut [u8]) -> Result<(usize, datagram::Address), datagram::Error> { Err(datagram::Error::Again) }
            fn close(&mut self, _: ()) {}
            fn now_ms(&self) -> u64 { 0 }
            fn local(&self) -> Option<([u8; 4], u8)> { None }
        }
        let policy = || (Policy::parse(b"absd-net-access/1\nallow 10.0.2.2 8080\nlifetime-ms 60000\nscope-ms 600000\n").unwrap(), String::new());
        let open = {
            let body = absd_net::appnet::encode(absd_net::appnet::Header { op: absd_net::appnet::OPEN, status: 0, slot: 0, generation: 0 }, &[0x1f, 0x90, 10, 0, 2, 2, 0]);
            let mut f = (body.len() as u16).to_be_bytes().to_vec();
            f.extend(body);
            f
        };
        let run = |request: Request| -> (usize, bool) {
            let mut store = Memory::new();
            let mut owner = Owner::open(&mut store, snapshot());
            owner.runtime_available = true;
            let issuer: Shared = Rc::new(RefCell::new(Issuer::new(true, |b| { b.fill(7); Ok(()) })));
            let mut nic = Engine::default();
            // Session A holds a live grant; session B is the inspector.
            let a = Chan(Rc::new(RefCell::new((2, open.clone(), Vec::new()))));
            let _la = Lease::open(&issuer, Context::Remote, vec![a.clone()]);
            let lb = Lease::open(&issuer, Context::Remote, vec![]);
            let step = |issuer: &Shared, nic: &mut Engine, owner: &Owner, now: u64| {
                issuer.borrow_mut().step(nic, true, administrative_drain(false, false, owner.new_network_admission()), now, &policy);
            };
            for _ in 0..4 { step(&issuer, &mut nic, &owner, 0); }
            assert_eq!(nic.live, 1, "session A holds a grant");
            // B's request, exactly as sshd decides it: held only if mutating.
            let bytes = request.encode();
            let holds = configuration_holds(&bytes);
            let mut t = 100;
            if holds {
                while !lb.configuration_may_proceed(t) { step(&issuer, &mut nic, &owner, t); t += 250; }
            }
            let _ = owner.request(&mut store, origin(1, true), Request::decode(&bytes).unwrap(), t, false);
            while t <= 100 + 3 * DRAIN_MS { step(&issuer, &mut nic, &owner, t); t += 250; }
            (nic.live, holds)
        };
        assert_eq!(run(Request::Show(None)), (1, false), "show must not retire A's grant");
        assert_eq!(run(Request::Show(Some(1))), (1, false));
        assert_eq!(run(Request::Check { component: 3, bytes: b"absd\n".to_vec() }), (1, false), "check must not retire it");
        // Positive control: a mutating request takes part in the lifecycle.
        let mut changed = snapshot();
        changed.0[3] = b"other\n".to_vec();
        let (live, holds) = run(Request::Apply { revision: 2, replacements: vec![(3, changed.0[3].clone())] });
        assert!(holds && live == 0, "apply drains and fences ({live}, {holds})");
        let _ = an::MAX_WAITING;
    }
    #[test]
    fn disabled_configuration_administration_preserves_existing_network_service() {
        let mut owner = Owner::unavailable(snapshot(), "noncanonical authorization path".into());
        // Native configuration_owner deliberately retains the already-running
        // transport when configuration administration is unavailable.
        owner.runtime_available = true;
        assert!(owner.admission_blocked);
        assert!(owner.ssh_admission());
        assert!(owner.new_network_admission());
    }
    #[test]
    fn failed_restore_preserves_unknown_rollback_durability_for_local_inspection() {
        let mut store = Memory::new();
        let mut owner = Owner::open(&mut store, snapshot());
        trial(&mut owner, &mut store);
        owner.phase = Phase::Drain;
        store.unreadable = true;
        assert!(owner.activation_failed(&mut store, 1, "candidate failed"));
        assert!(owner.error.as_ref().unwrap().contains("UNKNOWN"));
        let calls = store.calls;
        assert!(owner.activation_failed(&mut store, 2, "restore failed"));
        let show = owner.request(&mut store, origin(1, true), Request::Show(None), 3, false).unwrap();
        assert!(show.contains("UNKNOWN"));
        assert!(show.contains("restore failed"));
        assert_eq!(store.calls, calls);
        assert!(!owner.ssh_admission());
    }
    #[test]
    fn lost_confirm_ack_never_resurrects_old_keys_and_reconciles_actual_selector() {
        let mut store = Memory::new();
        let mut owner = Owner::open(&mut store, snapshot());
        trial(&mut owner, &mut store);
        store.lose_confirm = true;
        assert!(
            owner
                .request(&mut store, origin(2, false), Request::Confirm(2), 10, false)
                .unwrap_err()
                .contains("UNKNOWN")
        );
        store.unreadable = true;
        owner.tick(&mut store, 999999);
        assert_eq!(owner.phase, Phase::UnknownConfirm);
        assert_eq!(owner.active_id, 2);
        assert!(
            owner
                .request(
                    &mut store,
                    origin(2, true),
                    Request::Rollback(2),
                    999999,
                    false
                )
                .is_err()
        );
        store.unreadable = false;
        owner.tick(&mut store, 999999);
        assert_eq!(owner.phase, Phase::Stable);
        assert_eq!(owner.active_id, 2);
    }
    #[test]
    fn busy_endpoint_validation_failure_and_stale_revision_do_not_persist() {
        let mut store = Memory::new();
        let mut owner = Owner::open(&mut store, snapshot());
        let calls = store.calls;
        for (revision, bytes, busy) in [
            (1, snapshot().0[0].clone(), false),
            (2, b"address broken".to_vec(), false),
            (
                2,
                b"address 10.0.2.17\nnetmask 255.255.255.0\n".to_vec(),
                true,
            ),
        ] {
            assert!(
                owner
                    .request(
                        &mut store,
                        origin(1, false),
                        Request::Try {
                            revision,
                            component: 0,
                            seconds: 5,
                            bytes
                        },
                        0,
                        busy
                    )
                    .is_err()
            );
        }
        assert_eq!(store.calls, calls);
        assert_eq!(store.state.pending, 0);
    }
    #[test]
    fn explicit_local_confirmation_records_its_basis() {
        let mut store = Memory::new();
        let mut owner = Owner::open(&mut store, snapshot());
        trial(&mut owner, &mut store);
        assert!(
            owner
                .request(&mut store, origin(0, true), Request::Confirm(2), 10, false)
                .unwrap()
                .contains("basis=local-operator")
        );
    }
    #[test]
    fn unavailable_storage_does_not_prepare_and_capacity_is_admission_policy() {
        let mut store = Memory::new();
        let mut owner = Owner::unavailable(snapshot(), "read failure".into());
        assert!(
            owner
                .request(
                    &mut store,
                    origin(0, true),
                    Request::Try {
                        revision: 0,
                        component: 0,
                        seconds: 5,
                        bytes: snapshot().0[0].clone()
                    },
                    0,
                    false
                )
                .is_err()
        );
        assert_eq!(store.calls, 0);
        owner
            .request(&mut store, origin(0, true), Request::Show(None), 0, false)
            .unwrap();
        owner.tick(&mut store, 1);
        assert_eq!(
            store.calls, 0,
            "observation must not enable a consumer that cannot use this profile"
        );
        let owner = Owner::open(&mut store, snapshot());
        let mut candidate = owner.active.clone();
        candidate.0[1] = b"max-connections 3\n".to_vec();
        assert!(!owner.transport_changes(&candidate));
        candidate.0[1] = b"port 2222\n".to_vec();
        assert!(owner.transport_changes(&candidate));
        candidate.0[1] = b"idle-timeout 180\n".to_vec();
        assert!(!owner.transport_changes(&candidate));
    }
}

#[cfg(test)]
mod cold_recovery_tests {
    use super::*;
    use base64::Engine;
    struct ColdStore {
        state: State,
        snapshot: Snapshot,
        good: Snapshot,
        basis: u8,
    }
    impl Store for ColdStore {
        fn call(&mut self, bytes: &[u8]) -> Result<Info, String> {
            let mut r = Reader(bytes);
            let op = r.u8().unwrap();
            if op != config::GET {
                assert_eq!(r.u64(), Some(self.state.revision));
                match op {
                    config::TRY => {
                        let _seconds = r.u16().unwrap();
                        self.snapshot = Snapshot::decode(&mut r).unwrap();
                        self.state.pending = self.state.next;
                        self.state.next += 1;
                        self.state.revision += 2;
                    }
                    config::CONFIRM => {
                        assert_eq!(r.u64(), Some(self.state.pending));
                        self.basis = r.u8().unwrap();
                        self.state.previous = self.state.good;
                        self.state.good = self.state.pending;
                        self.state.pending = 0;
                        self.state.revision += 1;
                        self.good = self.snapshot.clone();
                    }
                    config::ROLLBACK => {
                        self.state.pending = 0;
                        self.state.revision += 1;
                        self.snapshot = self.good.clone();
                    }
                    _ => panic!("unexpected cold request"),
                }
            }
            Ok(Info {
                state: Some(self.state),
                deadline: if self.state.pending != 0 {
                    Some(5000)
                } else {
                    None
                },
                snapshot: Some(self.snapshot.clone()),
            })
        }
    }
    fn setup() -> (Owner, ColdStore) {
        let key = base64::engine::general_purpose::STANDARD.encode(keys::public_blob(&[7; 32]));
        let snapshot = Snapshot::ssh([
            b"address invalid\n".to_vec(),
            b"port 22\n".to_vec(),
            format!("ssh-ed25519 {key}\n").into_bytes(),
            b"absd\n".to_vec(),
        ]);
        let mut store = ColdStore {
            state: State {
                revision: 2,
                good: 1,
                previous: 0,
                pending: 0,
                next: 2,
            },
            snapshot: snapshot.clone(),
            good: snapshot.clone(),
            basis: 0,
        };
        let mut owner = Owner::open(&mut store, snapshot);
        owner.runtime_available = false;
        owner.active_id = 0;
        (owner, store)
    }
    #[test]
    fn malformed_network_can_be_locally_confirmed_for_next_boot_without_claiming_nic_activation() {
        let (mut owner, mut store) = setup();
        assert_eq!(owner.state.unwrap().good, 1);
        assert!(owner.validation_error);
        let origin = Origin {
            session: 1,
            generation: 0,
            local: true,
        };
        let result = owner
            .request(
                &mut store,
                origin,
                Request::Try {
                    revision: 2,
                    component: 0,
                    seconds: 5,
                    bytes: b"address 10.0.2.17\nnetmask 255.255.255.0\n".to_vec(),
                },
                0,
                true,
            )
            .unwrap();
        assert!(result.contains("NEXT BOOT"));
        assert_eq!(owner.phase, Phase::NextBoot);
        assert!(owner.target().is_none());
        assert!(
            owner
                .request(
                    &mut store,
                    Origin {
                        local: false,
                        ..origin
                    },
                    Request::Confirm(2),
                    1,
                    false
                )
                .is_err()
        );
        assert!(
            owner
                .request(&mut store, origin, Request::Confirm(2), 1, false)
                .unwrap()
                .contains("local-next-boot")
        );
        assert_eq!(store.basis, 3);
        assert_eq!(store.state.good, 2);
        assert_eq!(owner.active_id, 0);
        assert!(owner.show(None, 1).contains("observed-active=unavailable"));
    }
    #[test]
    fn cold_unconfirmed_deadline_restores_original_stored_identity_and_multiple_invalid_components_refuse()
     {
        let (mut owner, mut store) = setup();
        let origin = Origin {
            session: 1,
            generation: 0,
            local: true,
        };
        owner
            .request(
                &mut store,
                origin,
                Request::Try {
                    revision: 2,
                    component: 0,
                    seconds: 5,
                    bytes: b"address 10.0.2.17\nnetmask 255.255.255.0\n".to_vec(),
                },
                0,
                true,
            )
            .unwrap();
        owner.tick(&mut store, 5000);
        assert_eq!(store.state.good, 1);
        assert_eq!(store.state.pending, 0);
        assert_eq!(owner.active_id, 0);
        owner.desired.0[1] = b"port invalid\n".to_vec();
        let revision = owner.state.unwrap().revision;
        let selector = store.state;
        let error = owner
            .request(
                &mut store,
                origin,
                Request::Apply {
                    revision,
                    replacements: vec![(3, b"new-name\n".to_vec())],
                },
                6000,
                true,
            )
            .unwrap_err();
        assert!(error.contains("network:") && error.contains(SSH_COMPONENT_LABEL));
        assert_eq!(store.state, selector);
    }
}


#[cfg(test)]
mod optional_ssh_tests {
    use super::{Snapshot, validate};

    #[test]
    fn absent_ssh_components_do_not_block_local_configuration() {
        let snapshot = Snapshot::required([
            b"address 10.0.2.15\nnetmask 255.255.255.0\ngateway 10.0.2.2\n".to_vec(),
            b"absd\n".to_vec(),
        ]);
        assert!(snapshot.0[1].is_empty());
        assert!(snapshot.0[2].is_empty());
        validate(&snapshot).unwrap();
    }
}
