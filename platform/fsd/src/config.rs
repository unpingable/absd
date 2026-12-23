//! Bounded configuration generations owned by FSD's private control channel.
//! The selector is durable desired state; the network owner separately reports
//! observed runtime state. Boot always selects known-good over an unconfirmed trial.
use crate::proto::Reader;
use absd_fs::{Device, Error, Fs, Kind, OpenFlags};
use alloc::{format, vec::Vec};

pub const ROOT: &[u8] = b"/absd/config";
pub const SELECTOR: &[u8] = b"/absd/config/selector";
#[path = "config_components.rs"]
mod declarations;
pub use declarations::{COMPONENTS, LABELS, MAX_FILE, MIN_TRIAL_SECONDS, MAX_TRIAL_SECONDS, NAMES, NET_ACCESS, PATHS, REQUIRED};
pub const STATE_BYTES: usize = 56;
pub const GET: u8 = 0;
pub const READ: u8 = 1;
pub const INIT: u8 = 2;
pub const TRY: u8 = 3;
pub const CONFIRM: u8 = 4;
pub const ROLLBACK: u8 = 5;
pub const APPLY: u8 = 6;
pub const MAGIC: &[u8; 8] = b"ABSDCF01";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub revision: u64,
    pub good: u64,
    pub previous: u64,
    pub pending: u64,
    pub next: u64,
}
impl State {
    pub fn valid(self) -> bool {
        self.revision > 0
            && (self.good > 0 || (self.previous == 0 && self.pending == 0))
            && self.next > self.good
            && self.next > self.previous
            && self.next > self.pending
            && (self.previous == 0 || self.previous != self.good)
            && (self.pending == 0 || (self.pending != self.good && self.pending != self.previous))
    }
    pub fn encode(self) -> [u8; STATE_BYTES] {
        let mut out = [0; STATE_BYTES];
        out[..8].copy_from_slice(MAGIC);
        for (at, value) in [
            self.revision,
            self.good,
            self.previous,
            self.pending,
            self.next,
        ]
        .iter()
        .enumerate()
        {
            out[8 + at * 8..16 + at * 8].copy_from_slice(&value.to_le_bytes());
        }
        let check = crate::proto::fnv1a(&out[..48]);
        out[48..].copy_from_slice(&check.to_le_bytes());
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != STATE_BYTES
            || &bytes[..8] != MAGIC
            || crate::proto::fnv1a(&bytes[..48]).to_le_bytes() != bytes[48..]
        {
            return Err(Error::Invalid);
        }
        let mut r = Reader(&bytes[8..48]);
        let s = Self {
            revision: r.u64().ok_or(Error::Invalid)?,
            good: r.u64().ok_or(Error::Invalid)?,
            previous: r.u64().ok_or(Error::Invalid)?,
            pending: r.u64().ok_or(Error::Invalid)?,
            next: r.u64().ok_or(Error::Invalid)?,
        };
        if !s.valid() {
            return Err(Error::Invalid);
        }
        Ok(s)
    }
    pub fn selected(self) -> u64 {
        if self.pending != 0 {
            self.pending
        } else {
            self.good
        }
    }
    fn advance(mut self) -> Result<Self, Error> {
        self.revision = self.revision.checked_add(1).ok_or(Error::Invalid)?;
        Ok(self)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot(pub [Vec<u8>; COMPONENTS.len()]);
impl Snapshot {
    /// The required components in declaration order, every optional one absent.
    pub fn required(files: [Vec<u8>; REQUIRED]) -> Self {
        let mut all: [Vec<u8>; COMPONENTS.len()] = core::array::from_fn(|_| Vec::new());
        let mut files = files.into_iter();
        for (index, component) in COMPONENTS.iter().enumerate() {
            if !component.optional {
                all[index] = files.next().expect("one file per required component");
            }
        }
        assert!(files.next().is_none());
        Self(all)
    }
    /// An SSH-enabled snapshot in the established four-entry form, with the
    /// optional application-network component absent.
    pub fn ssh(files: [Vec<u8>; 4]) -> Self {
        let mut all: [Vec<u8>; COMPONENTS.len()] = core::array::from_fn(|_| Vec::new());
        for (slot, file) in all.iter_mut().zip(files) {
            *slot = file;
        }
        Self(all)
    }
    /// Entries a canonical encoding carries: through the last required
    /// component or the last nonempty optional component, whichever is later.
    fn optional_entries(&self) -> usize {
        let required = COMPONENTS.iter().rposition(|component| !component.optional).map_or(0, |last| last + 1 - REQUIRED);
        let optional = self.0[REQUIRED..].iter().rposition(|file| !file.is_empty()).map_or(0, |last| last + 1);
        required.max(optional)
    }
    /// A snapshot is the last field of every message that carries one. Every
    /// entry has a length. The established four entries always appear; a
    /// trailing optional entry follows only while it is nonempty. Thus a
    /// snapshot with SSH and net-access absent is byte-for-byte the four-entry
    /// form, with empty SSH entries. A final empty optional entry is refused:
    /// each snapshot has one encoding.
    pub fn decode(r: &mut Reader) -> Result<Self, Error> {
        let mut files: [Vec<u8>; COMPONENTS.len()] = core::array::from_fn(|_| Vec::new());
        let entry = |r: &mut Reader| -> Result<Vec<u8>, Error> {
            let len = r.u16().ok_or(Error::Invalid)? as usize;
            if len > MAX_FILE {
                return Err(Error::Invalid);
            }
            Ok(r.take(len).ok_or(Error::Invalid)?.to_vec())
        };
        for file in &mut files[..REQUIRED] {
            *file = entry(r)?;
        }
        let mut last = None;
        for file in &mut files[REQUIRED..] {
            if r.0.is_empty() {
                break;
            }
            *file = entry(r)?;
            last = Some(file.is_empty());
        }
        if last == Some(true) {
            return Err(Error::Invalid);
        }
        Ok(Self(files))
    }
    pub fn encode(&self, out: &mut Vec<u8>) {
        for file in &self.0[..REQUIRED + self.optional_entries()] {
            out.extend_from_slice(&(file.len() as u16).to_le_bytes());
            out.extend_from_slice(file);
        }
    }
}
pub fn directory(id: u64) -> Vec<u8> {
    format!("/absd/config/g{id:016x}").into_bytes()
}
pub fn path(id: u64, index: usize) -> Vec<u8> {
    format!("/absd/config/g{id:016x}/{}", NAMES[index]).into_bytes()
}
pub fn resolve(id: u64, logical: &[u8]) -> Option<Vec<u8>> {
    PATHS
        .iter()
        .position(|p| *p == logical)
        .map(|index| path(id, index))
}

/// Whether `logical` is an optional component's path.
pub fn optional(logical: &[u8]) -> bool {
    COMPONENTS.iter().any(|c| c.optional && c.logical == logical)
}

pub fn read<D: Device>(fs: &mut Fs<D>, path: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let size = fs.stat(path)?.size as usize;
    if size > limit {
        return Err(Error::Invalid);
    }
    let handle = fs.open(
        path,
        OpenFlags {
            read: true,
            ..Default::default()
        },
    )?;
    let mut bytes = alloc::vec![0;size];
    let result = fs.read_at(handle, 0, &mut bytes);
    let closed = fs.close(handle);
    let count = result?;
    closed?;
    if count != size {
        return Err(Error::Invalid);
    }
    Ok(bytes)
}
fn collect_replacement_temporaries<D: Device>(fs: &mut Fs<D>, directory: &[u8]) -> Result<(), Error> {
    let entries = match fs.read_dir(directory) {
        Ok(entries) => entries,
        Err(Error::NotFound) => return Ok(()),
        Err(error) => return Err(error),
    };
    for (name, attr) in entries {
        if !(0..64).any(|index| name == format!(".absd-replace-{index:04}").as_bytes()) {
            continue;
        }
        if attr.kind != Kind::File {
            return Err(Error::Invalid);
        }
        let mut path = directory.to_vec();
        path.push(b'/');
        path.extend_from_slice(&name);
        // FSD is the sole writer of these config directories and invokes
        // replacement synchronously. No replacement is in flight here.
        // Never sweep the shared /absd parent or another writer's directory.
        fs.unlink(&path)?;
    }
    Ok(())
}
fn put<D: Device>(fs: &mut Fs<D>, path: &[u8], bytes: &[u8]) -> Result<(), Error> {
    if path.starts_with(b"/absd/config/") {
        let end = path.iter().rposition(|byte| *byte == b'/').ok_or(Error::Invalid)?;
        collect_replacement_temporaries(fs, &path[..end])?;
    }
    fs.replace_file(path, bytes)
}
fn ensure<D: Device>(fs: &mut Fs<D>, path: &[u8]) -> Result<(), Error> {
    match fs.mkdir(path) {
        Ok(()) => Ok(()),
        Err(Error::Exists) if fs.stat(path)?.kind == Kind::Dir => Ok(()),
        Err(e) => Err(e),
    }
}
fn persist<D: Device>(fs: &mut Fs<D>, state: State) -> Result<(), Error> {
    put(fs, SELECTOR, &state.encode())
}
fn require_reader_fence<D: Device>(fs: &mut Fs<D>) -> Result<(), Error> {
    let bytes = read(fs, crate::release::SELECTED, 1024)?;
    if absd_release::parse_selection(&bytes)
        .map_err(|_| Error::Invalid)?
        .1
    {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}
fn install_reader_fence<D: Device>(fs: &mut Fs<D>) -> Result<(), Error> {
    let bytes = read(fs, crate::release::SELECTED, 1024)?;
    let (id, required) = absd_release::parse_selection(&bytes).map_err(|_| Error::Invalid)?;
    if required {
        return Ok(());
    }
    let selected = absd_release::selected_bytes(id, true).map_err(|_| Error::Invalid)?;
    put(fs, crate::release::SELECTED, &selected)
}

#[derive(Default)]
pub struct Store {
    pub state: Option<State>,
    pub deadline: Option<u64>,
}
impl Store {
    pub fn recover<D: Device>(&mut self, fs: &mut Fs<D>) -> Result<(), Error> {
        self.state = match read(fs, SELECTOR, STATE_BYTES) {
            Ok(bytes) => Some(State::decode(&bytes)?),
            Err(Error::NotFound) => None,
            Err(e) => return Err(e),
        };
        if self.state.is_some() {
            require_reader_fence(fs)?;
        }
        // A monotonic deadline never crosses boot epochs. Unconfirmed state is
        // retired before the service offers any configuration to its clients.
        if let Some(state) = self.state.filter(|s| s.pending != 0) {
            let next = State {
                pending: 0,
                ..state.advance()?
            };
            persist(fs, next)?;
            self.state = Some(next);
        }
        self.deadline = None;
        if let Some(state) = self.state.filter(|s| s.good != 0) {
            self.snapshot(fs, state.good)?;
            if state.previous != 0 {
                self.snapshot(fs, state.previous)?;
            }
        }
        self.collect(fs, &[])?;
        Ok(())
    }
    pub fn snapshot<D: Device>(&self, fs: &mut Fs<D>, id: u64) -> Result<Snapshot, Error> {
        let state = self.state.ok_or(Error::NotFound)?;
        if id == 0 || ![state.good, state.previous, state.pending].contains(&id) {
            return Err(Error::Invalid);
        }
        let mut files = core::array::from_fn(|_| Vec::new());
        for (index, file) in files.iter_mut().enumerate() {
            *file = match read(fs, &path(id, index), MAX_FILE) {
                // A generation staged before the component existed, or one
                // whose operator never supplied it: absent, read as empty.
                Err(Error::NotFound) if COMPONENTS[index].optional => Vec::new(),
                other => other?,
            };
        }
        Ok(Snapshot(files))
    }
    pub fn selected(&self) -> Option<u64> {
        self.state.map(State::selected).filter(|&id| id != 0)
    }
    pub fn resolve(&self, logical: &[u8]) -> Option<Vec<u8>> {
        self.selected().and_then(|id| resolve(id, logical))
    }
    fn stage<D: Device>(&self, fs: &mut Fs<D>, id: u64, snapshot: &Snapshot) -> Result<(), Error> {
        ensure(fs, b"/absd")?;
        ensure(fs, ROOT)?;
        fs.mkdir(&directory(id))?;
        for (index, bytes) in snapshot.0.iter().enumerate() {
            if bytes.len() > MAX_FILE {
                return Err(Error::Invalid);
            }
            // An absent optional component has no file, in every generation.
            if COMPONENTS[index].optional && bytes.is_empty() {
                continue;
            }
            put(fs, &path(id, index), bytes)?;
        }
        Ok(())
    }
    /// Retain only good, previous and pending. An open retired generation
    /// blocks another trial instead of allowing unbounded retained history.
    pub fn collect<D: Device>(&self, fs: &mut Fs<D>, blocked: &[u64]) -> Result<(), Error> {
        collect_replacement_temporaries(fs, ROOT)?;
        let Some(state) = self.state else {
            return Ok(());
        };
        for (name, attr) in fs.read_dir(ROOT)? {
            if matches!(name.as_slice(), b"selector" | b"selector.new") {
                continue;
            }
            let Some(text) = core::str::from_utf8(&name)
                .ok()
                .and_then(|s| s.strip_prefix('g'))
            else {
                return Err(Error::Invalid);
            };
            if text.len() != 16
                || !text
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                || attr.kind != Kind::Dir
            {
                return Err(Error::Invalid);
            }
            let id = u64::from_str_radix(text, 16).map_err(|_| Error::Invalid)?;
            if id == 0 || id >= state.next {
                return Err(Error::Invalid);
            }
            if [state.good, state.previous, state.pending].contains(&id) {
                collect_replacement_temporaries(fs, &directory(id))?;
                continue;
            }
            if blocked.contains(&id) {
                return Err(Error::WouldBlock);
            }
            fs.remove_tree(&directory(id), true)?;
        }
        Ok(())
    }
    pub fn info<D: Device>(&self, fs: &mut Fs<D>) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        out.push(
            self.state
                .map_or(0, |state| if state.good == 0 { 2 } else { 1 }),
        );
        if let Some(state) = self.state {
            out.extend_from_slice(&state.encode());
            out.extend_from_slice(&self.deadline.unwrap_or(0).to_le_bytes());
            if state.good != 0 {
                self.snapshot(fs, state.selected())?.encode(&mut out);
            }
        }
        Ok(out)
    }
    pub fn expire<D: Device>(&mut self, fs: &mut Fs<D>, now: u64) -> Result<bool, Error> {
        if self.deadline.is_none_or(|deadline| now < deadline) {
            return Ok(false);
        }
        let state = self.state.ok_or(Error::Invalid)?;
        if state.pending == 0 {
            self.deadline = None;
            return Ok(false);
        }
        let next = State {
            pending: 0,
            ..state.advance()?
        };
        persist(fs, next)?;
        self.state = Some(next);
        self.deadline = None;
        Ok(true)
    }
    pub fn request<D: Device>(
        &mut self,
        fs: &mut Fs<D>,
        r: &mut Reader,
        now: u64,
        blocked: &[u64],
    ) -> Result<Vec<u8>, Error> {
        let op = r.u8().ok_or(Error::Invalid)?;
        if op == GET {
            if !r.0.is_empty() {
                return Err(Error::Invalid);
            }
            // A missing reply is not evidence of the cached selector. Read
            // the actual namespace; a poisoned mount must keep this UNKNOWN.
            self.state = match read(fs, SELECTOR, STATE_BYTES) {
                Ok(bytes) => Some(State::decode(&bytes)?),
                Err(Error::NotFound) if self.state.is_none() => None,
                Err(error) => return Err(error),
            };
            if self.state.is_none_or(|state| state.pending == 0) {
                self.deadline = None;
            }
            return self.info(fs);
        }
        if op == READ {
            let id = r.u64().ok_or(Error::Invalid)?;
            if !r.0.is_empty() {
                return Err(Error::Invalid);
            }
            let mut out = Vec::new();
            self.snapshot(fs, id)?.encode(&mut out);
            return Ok(out);
        }
        let expected = r.u64().ok_or(Error::Invalid)?;
        if expected != self.state.map_or(0, |s| s.revision) {
            return Err(Error::WouldBlock);
        }
        match op {
            INIT if self.state.is_none_or(|s| s.good == 0) => {
                let snapshot = Snapshot::decode(r)?;
                if !r.0.is_empty() {
                    return Err(Error::Invalid);
                }
                ensure(fs, b"/absd")?;
                install_reader_fence(fs)?;
                ensure(fs, ROOT)?;
                let state = self.state.unwrap_or(State {
                    revision: 0,
                    good: 0,
                    previous: 0,
                    pending: 0,
                    next: 1,
                });
                self.collect(fs, blocked)?;
                // Reserve the ID durably before constructing its files. A
                // crash leaves an explicit legacy selection and burns the ID.
                let reserved = State {
                    next: state.next.checked_add(1).ok_or(Error::Invalid)?,
                    ..state.advance()?
                };
                persist(fs, reserved)?;
                self.state = Some(reserved);
                self.stage(fs, state.next, &snapshot)?;
                let selected = State {
                    good: state.next,
                    ..reserved.advance()?
                };
                persist(fs, selected)?;
                self.state = Some(selected);
            }
            TRY => {
                let state = self.state.ok_or(Error::Invalid)?;
                if state.pending != 0 {
                    return Err(Error::WouldBlock);
                }
                let seconds = r.u16().ok_or(Error::Invalid)?;
                if !(MIN_TRIAL_SECONDS..=MAX_TRIAL_SECONDS).contains(&seconds) {
                    return Err(Error::Invalid);
                }
                let until = now
                    .checked_add(u64::from(seconds) * 1000)
                    .ok_or(Error::Invalid)?;
                let snapshot = Snapshot::decode(r)?;
                if !r.0.is_empty() {
                    return Err(Error::Invalid);
                }
                // Authority is never provisional: neither the keys nor the
                // application network policy change in a timed trial.
                let good = self.snapshot(fs, state.good)?;
                if snapshot.0[2] != good.0[2] || snapshot.0[NET_ACCESS] != good.0[NET_ACCESS] {
                    return Err(Error::Denied);
                }
                self.collect(fs, blocked)?;
                let reserved = State {
                    next: state.next.checked_add(1).ok_or(Error::Invalid)?,
                    ..state.advance()?
                };
                persist(fs, reserved)?;
                self.state = Some(reserved);
                self.stage(fs, state.next, &snapshot)?;
                let next = State {
                    pending: state.next,
                    ..reserved.advance()?
                };
                persist(fs, next)?;
                self.state = Some(next);
                self.deadline = Some(until);
            }
            APPLY => {
                let state = self.state.ok_or(Error::Invalid)?;
                if state.good == 0 || state.pending != 0 { return Err(Error::WouldBlock); }
                let basis = r.u8().ok_or(Error::Invalid)?;
                if !matches!(basis, 1..=3) { return Err(Error::Denied); }
                let session = r.u64().ok_or(Error::Invalid)?;
                let snapshot = Snapshot::decode(r)?;
                if !r.0.is_empty() { return Err(Error::Invalid); }
                // A stored optional component is never dropped by a write:
                // only a writer that does not know it would send none, and
                // that would silently undo the policy it holds.
                let good = self.snapshot(fs, state.good)?;
                if (REQUIRED..COMPONENTS.len()).any(|i| !good.0[i].is_empty() && snapshot.0[i].is_empty()) {
                    return Err(Error::Denied);
                }
                self.collect(fs, blocked)?;
                // Reservation never publishes provisional authority. A crash
                // before final selection leaves the old good profile selected.
                let reserved = State {
                    next: state.next.checked_add(1).ok_or(Error::Invalid)?,
                    ..state.advance()?
                };
                persist(fs, reserved)?;
                self.state = Some(reserved);
                self.stage(fs, state.next, &snapshot)?;
                let receipt = format!("basis={} session={session} monotonic-ticks={now}\n",
                    match basis { 1=>"explicit-ssh-session",2=>"explicit-local-operator",_=>"explicit-local-next-boot" });
                put(fs, &format!("/absd/config/g{:016x}/confirmation", state.next).into_bytes(), receipt.as_bytes())?;
                let selected = State { good:state.next, previous:state.good, pending:0, ..reserved.advance()? };
                persist(fs, selected)?;
                self.state = Some(selected);
                self.deadline = None;
            }
            CONFIRM | ROLLBACK => {
                let state = self.state.ok_or(Error::Invalid)?;
                let id = r.u64().ok_or(Error::Invalid)?;
                if id == 0 || id != state.pending {
                    return Err(Error::WouldBlock);
                }
                let mut receipt = Vec::new();
                if op == CONFIRM {
                    let basis = r.u8().ok_or(Error::Invalid)?;
                    if !matches!(basis, 1..=3) {
                        return Err(Error::Denied);
                    }
                    let session = r.u64().ok_or(Error::Invalid)?;
                    receipt = format!(
                        "basis={} session={session} monotonic-ticks={now}\n",
                        if basis == 1 {
                            "new-candidate-ssh-session"
                        } else if basis == 2 {
                            "local-operator"
                        } else {
                            "local-next-boot"
                        }
                    )
                    .into_bytes();
                    if self.deadline.is_none_or(|end| now >= end) {
                        return Err(Error::WouldBlock);
                    }
                }
                if !r.0.is_empty() {
                    return Err(Error::Invalid);
                }
                let next = if op == CONFIRM {
                    State {
                        good: id,
                        previous: state.good,
                        pending: 0,
                        ..state.advance()?
                    }
                } else {
                    State {
                        pending: 0,
                        ..state.advance()?
                    }
                };
                if op == CONFIRM {
                    put(
                        fs,
                        &format!("/absd/config/g{id:016x}/confirmation").into_bytes(),
                        &receipt,
                    )?;
                }
                persist(fs, next)?;
                self.state = Some(next);
                self.deadline = None;
            }
            _ => return Err(Error::Invalid),
        }
        self.info(fs)
    }
}

/// Enrollment promises one physical key-file commit. Once a selector exists,
/// that legacy path is not the selected consumer. Refuse before writable guard
/// admission, including malformed/bootstrap selectors; never claim a key change
/// that SSHD would ignore. This guard itself changes no filesystem state.
pub fn legacy_enrollment_allowed<D: Device>(fs: &Fs<D>) -> Result<(), Error> {
    match fs.stat(SELECTOR) {
        Err(Error::NotFound) => Ok(()),
        Ok(_) => Err(Error::WouldBlock),
        Err(error) => Err(error),
    }
}

/// /etc/hostname has one bounded ASCII DNS-style name; this is a display
/// identity, not DNS registration or authorization. Shared by validator/consumer.
pub fn hostname(bytes: &[u8]) -> Result<alloc::string::String, &'static str> {
    let text = core::str::from_utf8(bytes).map_err(|_| "hostname is not UTF-8")?;
    let name = text.strip_suffix('\n').unwrap_or(text);
    if name.is_empty()
        || name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("hostname must be bounded ASCII labels separated by dots");
    }
    Ok(name.into())
}
