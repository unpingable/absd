use super::package::{component, digest, digest_file, hex_id, invalid, read_file, Archive, Manifest, MANIFEST, MAX_ENTRIES, MAX_MANIFEST};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const PENDING_INSTALL: &str = "pending-install";
const PENDING_SELECTION: &str = "pending-selection";
const PENDING_RUN_PREFIX: &str = ".pending-";
const STORE_FORMAT: &[u8] = b"1\n";
const PENDING_FORMAT: &str = "format.pending";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunState {
    Starting,
    Running,
}

#[derive(Debug, PartialEq, Eq)]
struct RunRecord {
    boot: [u8; 16],
    artifact: String,
    state: RunState,
    pid: u64,
    parent: u64,
    incarnation: u64,
    /// The launcher's own incarnation. `None` only for a legacy v1 record.
    parent_incarnation: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CensusRow {
    pid: u64,
    parent: u64,
    incarnation: u64,
    state: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunDisposition {
    Remove,
    Running,
    PendingStart,
}

fn boot_id() -> io::Result<[u8; 16]> {
    boot_id_impl()
}

#[cfg(target_os = "absd")]
fn boot_id_impl() -> io::Result<[u8; 16]> {
    absd_runtime::boot_id().map_err(|code| invalid(format!("boot ID unavailable ({code})")))
}

#[cfg(not(target_os = "absd"))]
fn boot_id_impl() -> io::Result<[u8; 16]> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let mut id = [0; 16];
    let hex = text.trim().replace('-', "");
    if hex.len() != 32 {
        return Err(invalid("malformed host boot ID"));
    }
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).map_err(|_| invalid("malformed host boot ID"))?;
    }
    Ok(id)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A run is named by its launcher's PID and incarnation, so a later launcher
/// that reuses the PID of a killed one never collides with its reference.
fn run_id(record: &RunRecord) -> String {
    let boot = hex(&record.boot);
    match record.parent_incarnation {
        Some(launcher) => format!("{}-{}.{}-{}", &boot[..16], record.parent, launcher, &record.artifact[..16]),
        None => format!("{}-{}-{}", &boot[..16], record.parent, &record.artifact[..16]),
    }
}

fn run_bytes(record: &RunRecord) -> Vec<u8> {
    let state = match record.state { RunState::Starting => "starting", RunState::Running => "running" };
    let mut text = format!("{}\nboot {}\nartifact {}\nstate {}\npid {}\nparent {}\nincarnation {}\n",
            if record.parent_incarnation.is_some() { "v2" } else { "v1" },
            hex(&record.boot), record.artifact, state, record.pid, record.parent, record.incarnation);
    if let Some(launcher) = record.parent_incarnation {
        text.push_str(&format!("parent-incarnation {launcher}\n"));
    }
    text.into_bytes()
}

fn parse_run(bytes: &[u8]) -> io::Result<RunRecord> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("malformed run record"))?;
    let lines = text.lines().collect::<Vec<_>>();
    let legacy = match (lines.first(), lines.len()) {
        (Some(&"v1"), 7) => true,
        (Some(&"v2"), 8) => false,
        _ => return Err(invalid("malformed run record")),
    };
    if !text.ends_with('\n') {
        return Err(invalid("malformed run record"));
    }
    fn value<'a>(line: &'a str, key: &str) -> io::Result<&'a str> {
        line.strip_prefix(key).ok_or_else(|| invalid("malformed run record"))
    }
    fn number(line: &str, key: &str) -> io::Result<u64> {
        value(line, key)?.parse().map_err(|_| invalid("malformed run record"))
    }
    let boot_hex = value(lines[1], "boot ")?;
    if boot_hex.len() != 32 {
        return Err(invalid("malformed run record"));
    }
    let mut boot = [0; 16];
    for (index, byte) in boot.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&boot_hex[index * 2..index * 2 + 2], 16).map_err(|_| invalid("malformed run record"))?;
    }
    let artifact = value(lines[2], "artifact ")?.to_owned();
    if !hex_id(&artifact) {
        return Err(invalid("malformed run record"));
    }
    let state = match value(lines[3], "state ")? {
        "starting" => RunState::Starting,
        "running" => RunState::Running,
        _ => return Err(invalid("malformed run record")),
    };
    let record = RunRecord {
        boot, artifact, state,
        pid: number(lines[4], "pid ")?,
        parent: number(lines[5], "parent ")?,
        incarnation: number(lines[6], "incarnation ")?,
        parent_incarnation: if legacy { None } else { Some(number(lines[7], "parent-incarnation ")?) },
    };
    let valid = record.parent != 0 && record.parent_incarnation != Some(0) && match record.state {
        RunState::Starting => record.pid == 0 && record.incarnation == 0,
        RunState::Running => record.pid != 0 && record.incarnation != 0,
    };
    if !valid {
        return Err(invalid("malformed run record"));
    }
    Ok(record)
}

fn read_run_reference(entry: &fs::DirEntry) -> io::Result<RunRecord> {
    let record = parse_run(&read_file(&entry.path(), 512)?)?;
    if entry.file_name() != run_id(&record).as_str() {
        return Err(invalid("run record identity does not match its name"));
    }
    Ok(record)
}

fn validate_census(rows: &[CensusRow]) -> io::Result<()> {
    if rows.iter().any(|row| row.incarnation == 0 || !(1..=8).contains(&row.state)) {
        return Err(invalid("malformed process census; run reference is unknown"));
    }
    Ok(())
}

#[cfg(any(target_os = "absd", test))]
fn no_live_children(rows: &[CensusRow], parent: u64) -> io::Result<bool> {
    validate_census(rows)?;
    Ok(!rows.iter().any(|row| row.parent == parent && !matches!(row.state, 5..=7)))
}

/// The launcher's own incarnation; unavailable means the launch is refused.
fn own_incarnation() -> io::Result<u64> {
    let rows = census()?;
    validate_census(&rows)?;
    let pid = std::process::id() as u64;
    let mut own = rows.iter().filter(|row| row.pid == pid && !matches!(row.state, 5..=7));
    match (own.next(), own.next()) {
        (Some(row), None) => Ok(row.incarnation),
        _ => Err(invalid("launcher process incarnation unavailable")),
    }
}

fn run_disposition(record: &RunRecord, boot: &[u8; 16], census: Option<&[CensusRow]>) -> io::Result<RunDisposition> {
    if &record.boot != boot {
        return Ok(RunDisposition::Remove);
    }
    let rows = census.ok_or_else(|| invalid("process census unavailable; run reference is unknown"))?;
    validate_census(rows)?;
    if record.state == RunState::Starting {
        return Ok(RunDisposition::PendingStart);
    }
    // PID and incarnation identify the child. Its parent is not identity: a
    // child whose launcher died may be adopted with both unchanged.
    let mut matches = rows.iter().filter(|row| row.pid == record.pid && row.incarnation == record.incarnation);
    let first = matches.next();
    if matches.next().is_some() {
        return Err(invalid("duplicate process incarnation in census"));
    }
    Ok(match first {
        Some(row) if row.state != 5 && row.state != 6 && row.state != 7 => RunDisposition::Running,
        _ => RunDisposition::Remove,
    })
}

#[cfg(target_os = "absd")]
fn census() -> io::Result<Vec<CensusRow>> {
    use absd_runtime::observation::{capacity_with_handle, read_with_handle, word};
    let diagnostics = absd_runtime::diagnostics_handle();
    let capacity = capacity_with_handle(diagnostics).map_err(|code| invalid(format!("process census unavailable ({code}) diagnostics={diagnostics}")))?;
    let mut rows = Vec::new();
    for slot in 0..capacity.processes {
        let record = read_with_handle(diagnostics, slot as u64).map_err(|code| invalid(format!("process census slot {slot} unavailable ({code})")))?;
        if word(&record, 1) != 1 || word(&record, 3) != slot as u64 {
            return Err(invalid("malformed process census"));
        }
        let state = word(&record, 7);
        if state != 0 {
            rows.push(CensusRow {
                pid: word(&record, 4), parent: word(&record, 5),
                incarnation: word(&record, 20), state,
            });
        }
    }
    Ok(rows)
}

#[cfg(not(target_os = "absd"))]
fn census() -> io::Result<Vec<CensusRow>> {
    let mut rows = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Ok(pid) = name.parse::<u64>() else { continue };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else { continue };
        let Some(end) = stat.rfind(')') else { return Err(invalid("malformed host process census")) };
        let fields = stat[end + 1..].split_whitespace().collect::<Vec<_>>();
        if fields.len() <= 19 {
            return Err(invalid("malformed host process census"));
        }
        let state = match fields[0] {
            "R" => 3,
            "S" | "D" | "I" | "W" => 4,
            "T" | "t" => 8,
            "Z" | "X" | "x" => 5,
            _ => return Err(invalid("malformed host process census")),
        };
        rows.push(CensusRow {
            pid,
            parent: fields[1].parse().map_err(|_| invalid("malformed host process census"))?,
            incarnation: fields[19].parse().map_err(|_| invalid("malformed host process census"))?,
            state,
        });
    }
    Ok(rows)
}

#[cfg(target_os = "absd")]
pub(crate) fn operator_home() -> io::Result<PathBuf> {
    Ok(PathBuf::from("/home/operator"))
}

#[cfg(not(target_os = "absd"))]
pub(crate) fn operator_home() -> io::Result<PathBuf> {
    let home = std::env::var_os("ABSD_PKG_TEST_HOME").map(PathBuf::from)
        .ok_or_else(|| invalid("host storage tests require ABSD_PKG_TEST_HOME"))?;
    if !home.is_absolute() || !fs::symlink_metadata(&home)?.is_dir() {
        return Err(invalid("host test home must be an absolute directory"));
    }
    Ok(home)
}

pub fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub fn directory(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_dir() {
        Ok(())
    } else {
        Err(invalid("expected a package directory"))
    }
}

pub fn ensure_directory(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => directory(path),
        Err(error) => Err(error),
    }
}

pub fn make_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = File::create_new(path)?;
    #[cfg(all(target_os = "absd", feature = "native-pkg-fixtures"))]
    if path.file_name().is_some_and(|name| name == PENDING_SELECTION)
        && std::env::var_os("ABSD_PKG_STOP_AFTER_CREATE").is_some_and(|value| value == "1")
    {
        let mut out = io::stdout().lock();
        writeln!(out, "pkg fixture: pending-selection created before write")?;
        out.flush()?;
        drop(out);
        absd_runtime::sleep_ticks(30_000);
        return Err(invalid("pkg fixture timed out waiting for session teardown"));
    }
    file.write_all(data)?;
    file.sync_all()
}

fn format_ready(root: &Path) -> io::Result<bool> {
    match read_file(&root.join("format"), STORE_FORMAT.len()) {
        Ok(bytes) if bytes == STORE_FORMAT => Ok(true),
        Ok(bytes) if bytes.is_empty() => Ok(false),
        Ok(_) => Err(invalid("unsupported package store format")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

// The caller holds the store lock. Store data can only follow format publication.
fn initialize_format(root: &Path) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let name = entry?.file_name();
        if name != "lock" && name != "format" && name != PENDING_FORMAT {
            return Err(invalid("package store format is incomplete alongside existing store data"));
        }
    }
    let pending = root.join(PENDING_FORMAT);
    match read_file(&pending, STORE_FORMAT.len()) {
        Ok(bytes) if STORE_FORMAT.starts_with(&bytes) => fs::remove_file(&pending)?,
        Ok(_) => return Err(invalid("unrecognized pending package store format")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    make_file(&pending, STORE_FORMAT)?;
    fs::rename(pending, root.join("format"))
}

pub struct Store {
    pub root: PathBuf,
    pub artifacts: PathBuf,
    pub profiles: PathBuf,
    _lock: Option<File>,
}

impl Store {
    fn paths() -> io::Result<(PathBuf, PathBuf, PathBuf)> {
        let root = operator_home()?.join(".pkg");
        let artifacts = root.join("artifacts");
        let profiles = root.join("profiles/operator");
        Ok((root, artifacts, profiles))
    }

    pub fn open_read() -> io::Result<Self> {
        let (root, artifacts, profiles) = Self::paths()?;
        if exists(&root)? {
            directory(&root)?;
            if !format_ready(&root)? {
                return Err(invalid("package store format is incomplete; use pkg recover"));
            }
        }
        Ok(Self { root, artifacts, profiles, _lock: None })
    }

    pub fn open_mut() -> io::Result<Self> {
        let (root, artifacts, profiles) = Self::paths()?;
        ensure_directory(&root)?;
        let lock_path = root.join("lock");
        if exists(&lock_path)? && !fs::symlink_metadata(&lock_path)?.is_file() {
            return Err(invalid("expected a regular package lock file"));
        }
        let lock = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(lock_path)?;
        lock.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => io::Error::new(io::ErrorKind::WouldBlock, "operator package store is busy"),
            std::fs::TryLockError::Error(error) => error,
        })?;
        if !format_ready(&root)? {
            initialize_format(&root)?;
        }
        ensure_directory(&artifacts)?;
        ensure_directory(&root.join("profiles"))?;
        ensure_directory(&profiles)?;
        ensure_directory(&root.join("runs"))?;
        let store = Self { root, artifacts, profiles, _lock: Some(lock) };
        store.recover()?;
        Ok(store)
    }

    pub fn install_archive(path: &Path, transfer: &str) -> io::Result<String> {
        let archive = Self::admitted_archive(path, transfer)?;
        Self::open_mut()?.install(archive)
    }

    fn admitted_archive(path: &Path, transfer: &str) -> io::Result<Archive> {
        let (root, _, _) = Self::paths()?;
        let (block, capacity, free) = store_space(root.parent().expect("package store has a parent"))?;
        let mut limit = quota_blocks(capacity, block)?;
        if !exists(&root)? {
            // A fresh store has no duplicate or published occupant to check.
            // Refuse its oversized transfer before creating any store objects.
            limit = limit.min(free / 2);
        }
        Archive::open(path, transfer, Some(limit.saturating_mul(block)))
    }

    // Recheck the local selection while holding the same lock that publishes
    // the verified archive. Never replace a conflicting operator choice.
    pub(crate) fn restore_selection(path: &Path, transfer: &str, name: &str, version: &str, id: &str) -> io::Result<()> {
        let archive = Self::admitted_archive(path, transfer)?;
        let m = Manifest::parse(&archive.manifest_bytes)?;
        if digest(&archive.manifest_bytes) != id || m.name != name || m.version != version {
            return Err(invalid("Archive does not match the exported package reference."));
        }
        let store = Self::open_mut()?;
        let current = store.selection(name)?;
        if current.as_ref().is_some_and(|(old, _)| old != id) {
            return Err(invalid("Another version is selected. Inspect it with pkg status first."));
        }
        store.install(archive)?;
        if current.is_none() {
            store.select(name, id)?;
        }
        Ok(())
    }

    fn install(&self, mut archive: Archive) -> io::Result<String> {
        let id = digest(&archive.manifest_bytes);
        let destination = self.artifacts.join(&id);
        if exists(&destination)? {
            self.artifact(&id)?;
            return Ok(id);
        }
        let stage = self.root.join(PENDING_INSTALL);
        if exists(&stage)? || exists(&self.root.join(PENDING_SELECTION))? {
            return Err(invalid("operator package store has pending state; use pkg status and pkg recover"));
        }
        self.admit_install(&archive)?;
        fs::create_dir(&stage)?;
        let result = (|| {
            // Recovery needs the validated manifest before any member can exist.
            make_file(&stage.join(MANIFEST), &archive.manifest_bytes)?;
            for (name, length) in archive.files() {
                let path = stage.join(name);
                fs::create_dir_all(path.parent().expect("validated payload path has a parent"))?;
                // FSD allocates and zero-fills the entire requested length.
                File::create_new(path)?.set_len(length)?;
            }
            archive.extract(&stage)?;
            Manifest::readback(&stage, &id)?;
            publish(&stage, &destination)
        })();
        if let Err(error) = result {
            if exists(&stage)? {
                recover_pending_tree(&stage, None).map_err(|cleanup| invalid(format!(
                    "{error}; pending install needs recovery: {cleanup}"
                )))?;
            }
            return Err(error);
        }
        Ok(id)
    }

    // The exclusive store lock covers admission, reservation, copy and publish.
    // Half the data-block capacity bounds aggregate package use. Checking
    // against half the currently free blocks leaves room for writes to
    // reserved blocks that FSD has already committed and must copy on write.
    fn admit_install(&self, archive: &Archive) -> io::Result<()> {
        let (block, capacity, free) = store_space(&self.root)?;
        let round = |length: u64| length.div_ceil(block);
        let needed = archive.files().try_fold(round(archive.manifest_bytes.len() as u64), |sum, (_, length)| {
            sum.checked_add(round(length)).ok_or_else(|| invalid("package reservation overflow"))
        })?;
        let mut used = 0u64;
        for artifact in fs::read_dir(&self.artifacts)? {
            let artifact = artifact?;
            if !artifact.file_type()?.is_dir() {
                return Err(invalid("unrecognized object in package store"));
            }
            let path = artifact.path();
            let bytes = read_file(&path.join(MANIFEST), MAX_MANIFEST)?;
            let manifest = Manifest::parse(&bytes)?;
            used = used.saturating_add(round(bytes.len() as u64));
            for name in manifest.files.keys() {
                let metadata = fs::symlink_metadata(path.join(name))?;
                if !metadata.is_file() {
                    return Err(invalid("unrecognized package file in store"));
                }
                used = used.saturating_add(round(metadata.len()));
            }
        }
        let quota = quota_blocks(capacity, block)?;
        if needed > quota.saturating_sub(used) || needed > free / 2 {
            return Err(invalid("package store quota or filesystem headroom exhausted"));
        }
        Ok(())
    }

    pub fn artifact(&self, id: &str) -> io::Result<Manifest> {
        if !hex_id(id) {
            return Err(invalid("invalid package artifact SHA-256"));
        }
        let path = self.artifacts.join(id);
        directory(&path)?;
        Manifest::readback(&path, id)
    }

    pub fn list(&self) -> io::Result<()> {
        if !exists(&self.artifacts)? {
            return Ok(());
        }
        directory(&self.artifacts)?;
        let ids = fs::read_dir(&self.artifacts)?.map(|entry| entry.map(|value| value.file_name())).collect::<io::Result<Vec<_>>>()?;
        let mut records = Vec::new();
        let mut incomplete = false;
        for id in ids {
            let manifest = id.to_str().ok_or_else(|| invalid("non-UTF-8 package artifact identity"))
                .and_then(|id| self.artifact(id));
            match manifest {
                Ok(manifest) => records.push((manifest.name, manifest.version, id)),
                Err(error) => {
                    eprintln!("pkg: cannot read artifact {id:?}: {error}");
                    incomplete = true;
                }
            }
        }
        records.sort();
        for (name, version, id) in records {
            println!("{name} {version} {}", id.to_string_lossy());
        }
        if incomplete {
            return Err(invalid("package list incomplete"));
        }
        Ok(())
    }

    pub(crate) fn selection(&self, name: &str) -> io::Result<Option<(String, Option<String>)>> {
        if !component(name) {
            return Err(invalid("invalid package name"));
        }
        let path = self.profiles.join(name);
        let bytes = match read_file(&path, 130) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        parse_selection(&bytes)
    }

    fn for_name(&self, name: &str, id: &str) -> io::Result<Manifest> {
        let manifest = self.artifact(id)?;
        if manifest.name != name {
            Err(invalid("artifact belongs to a different named package"))
        } else {
            Ok(manifest)
        }
    }

    fn select_checked(&self, name: &str, id: &str, previous: Option<&str>) -> io::Result<()> {
        self.for_name(name, id)?;
        if previous == Some(id) {
            return Ok(());
        }
        let staged = self.root.join(PENDING_SELECTION);
        make_file(&staged, format!("{id}\n{}\n", previous.unwrap_or_default()).as_bytes())?;
        fs::rename(staged, self.profiles.join(name))
    }

    pub fn select(&self, name: &str, id: &str) -> io::Result<()> {
        let previous = self.selection(name)?.and_then(|(current, previous)| {
            if current == id { previous } else { Some(current) }
        });
        self.select_checked(name, id, previous.as_deref())
    }

    pub fn rollback(&self, name: &str) -> io::Result<()> {
        let (current, previous) = self.selection(name)?.ok_or_else(|| invalid("package is not selected"))?;
        let previous = previous.ok_or_else(|| invalid("package has no previous selection"))?;
        self.select_checked(name, &previous, Some(&current))
    }

    pub fn forget_previous(&self, name: &str) -> io::Result<()> {
        let Some((current, previous)) = self.selection(name)? else {
            return Err(invalid("package is not selected"));
        };
        if previous.is_none() {
            return Ok(());
        }
        self.select_checked(name, &current, None)
    }

    pub fn deselect(&self, name: &str) -> io::Result<()> {
        if !component(name) {
            return Err(invalid("invalid package name"));
        }
        match fs::remove_file(self.profiles.join(name)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    #[cfg(target_os = "absd")]
    #[allow(dead_code)] // The managed shell queries this before opening a mutable store.
    pub fn selected_metadata(name: &str) -> io::Result<Option<Manifest>> {
        let (root, artifacts, profiles) = Self::paths()?;
        let store = Self { root, artifacts, profiles, _lock: None };
        let Some((id, _)) = store.selection(name)? else { return Ok(None) };
        if !format_ready(&store.root)? {
            return Err(invalid("package store format is incomplete; use pkg recover"));
        }
        let path = store.artifacts.join(&id);
        directory(&path)?;
        let manifest = Manifest::read_metadata(&path, &id)?;
        if manifest.name != name {
            return Err(invalid("artifact belongs to a different named package"));
        }
        Ok(Some(manifest))
    }

    pub fn selected(&self, name: &str) -> io::Result<(String, Manifest)> {
        let (id, _) = self.selection(name)?.ok_or_else(|| invalid("package is not selected"))?;
        let manifest = self.for_name(name, &id)?;
        Ok((id, manifest))
    }

    pub fn start_run(&self, artifact: &str) -> io::Result<String> {
        let record = RunRecord {
            boot: boot_id()?, artifact: artifact.to_owned(), state: RunState::Starting,
            pid: 0, parent: std::process::id() as u64, incarnation: 0,
            parent_incarnation: Some(own_incarnation()?),
        };
        let id = run_id(&record);
        let runs = self.root.join("runs");
        let temporary = runs.join(format!("{PENDING_RUN_PREFIX}{id}"));
        make_file(&temporary, &run_bytes(&record))?;
        publish(&temporary, &runs.join(&id))?;
        Ok(id)
    }

    pub fn register_run(&self, id: &str, pid: u64) -> io::Result<bool> {
        let path = self.root.join("runs").join(id);
        let previous = parse_run(&read_file(&path, 512)?)?;
        if previous.state != RunState::Starting || run_id(&previous) != id {
            return Err(invalid("owned starting run record changed"));
        }
        let rows = census()?;
        if rows.iter().any(|row| row.incarnation == 0 || !(1..=8).contains(&row.state)) {
            return Err(invalid("malformed process census; launch remains pending-start"));
        }
        let mut matches = rows.iter().filter(|row| row.pid == pid && row.parent == previous.parent && row.state != 5 && row.state != 6 && row.state != 7);
        let Some(row) = matches.next() else {
            return Ok(false);
        };
        if matches.next().is_some() {
            return Err(invalid("duplicate child process incarnation"));
        }
        let record = RunRecord {
            boot: previous.boot, artifact: previous.artifact, state: RunState::Running,
            pid, parent: previous.parent, incarnation: row.incarnation,
            parent_incarnation: previous.parent_incarnation,
        };
        let temporary = self.root.join("runs").join(format!("{PENDING_RUN_PREFIX}{id}"));
        make_file(&temporary, &run_bytes(&record))?;
        fs::rename(temporary, path)?;
        Ok(true)
    }

    /// A spawn error can follow publication on ABSD. Release the reference
    /// only when the caller can exclude a surviving child.
    pub fn finish_refused_run(&self, id: &str) -> io::Result<bool> {
        #[cfg(target_os = "absd")]
        {
            let parent = std::process::id() as u64;
            if !no_live_children(&census()?, parent)? {
                return Ok(false);
            }
        }
        self.finish_run(id)
    }

    pub fn finish_run(&self, id: &str) -> io::Result<bool> {
        let path = self.root.join("runs").join(id);
        let record = match read_file(&path, 512) {
            Ok(bytes) => parse_run(&bytes)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error),
        };
        if run_id(&record) != id || record.parent != std::process::id() as u64 {
            return Err(invalid("owned run record changed"));
        }
        fs::remove_file(path)?;
        Ok(true)
    }

    fn check_unreferenced(&self, artifact: &str) -> io::Result<()> {
        if exists(&self.profiles)? {
            for entry in fs::read_dir(&self.profiles)? {
                let entry = entry?;
                let name = entry.file_name().into_string().map_err(|_| invalid("reference-unknown; use pkg status and inspect profiles"))?;
                if !component(&name) || !entry.file_type()?.is_file() {
                    return Err(invalid("reference-unknown; use pkg status and inspect profiles"));
                }
                let Some((current, previous)) = self.selection(&name)? else { continue };
                if current == artifact {
                    return Err(invalid(format!("selected: {name}; use pkg deselect {name} before removal")));
                }
                if previous.as_deref() == Some(artifact) {
                    return Err(invalid(format!("rollback: {name}; use pkg forget-previous {name} before removal")));
                }
            }
        }
        let runs = self.root.join("runs");
        if !exists(&runs)? {
            return Ok(());
        }
        let boot = boot_id()?;
        let rows = census()?;
        let mut pending_start = false;
        for entry in fs::read_dir(runs)? {
            let entry = entry?;
            let record = read_run_reference(&entry).map_err(|error| {
                invalid(format!("reference-unknown; use pkg status and inspect runs: {error}"))
            })?;
            if record.artifact != artifact {
                continue;
            }
            match run_disposition(&record, &boot, Some(&rows))? {
                RunDisposition::Running => return Err(invalid("running: artifact has a live run reference")),
                RunDisposition::PendingStart => pending_start = true,
                RunDisposition::Remove => {}
            }
        }
        if pending_start {
            return Err(invalid("pending-start: artifact has an indeterminate launch reference"));
        }
        Ok(())
    }

    pub fn remove(&self, artifact: &str) -> io::Result<()> {
        self.artifact(artifact)?;
        self.check_unreferenced(artifact)?;
        let pending = self.root.join("pending-remove");
        ensure_directory(&pending)?;
        let destination = pending.join(artifact);
        publish(&self.artifacts.join(artifact), &destination)?;
        recover_pending_tree(&destination, Some(artifact))?;
        if fs::read_dir(&pending)?.next().is_none() {
            fs::remove_dir(pending)?;
        }
        Ok(())
    }

    fn recover_remove(&self) -> io::Result<()> {
        let pending = self.root.join("pending-remove");
        if !exists(&pending)? {
            return Ok(());
        }
        directory(&pending)?;
        for entry in fs::read_dir(&pending)? {
            let entry = entry?;
            let id = entry.file_name().into_string().map_err(|_| invalid("reference-unknown; use pkg status and inspect pending-remove"))?;
            if !hex_id(&id) {
                return Err(invalid("reference-unknown; use pkg status and inspect pending-remove"));
            }
            directory(&entry.path())?;
            if let Err(error) = self.check_unreferenced(&id) {
                eprintln!("pkg: retaining pending removal {id}: {error}");
                continue;
            }
            recover_pending_tree(&entry.path(), Some(&id))?;
        }
        if fs::read_dir(&pending)?.next().is_none() {
            fs::remove_dir(pending)?;
        }
        Ok(())
    }

    fn recover_runs(&self) -> io::Result<()> {
        let runs = self.root.join("runs");
        if !exists(&runs)? {
            return Ok(());
        }
        let mut observations = None;
        for entry in fs::read_dir(&runs)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_str().is_some_and(|name| name.starts_with(PENDING_RUN_PREFIX))
                && entry.file_type()?.is_file()
            {
                // A start has not spawned yet, or the authoritative starting record
                // still protects a child whose registration did not commit.
                fs::remove_file(entry.path())?;
                eprintln!("pkg: discarded uncommitted run record {name:?}");
                continue;
            }
            let disposition = read_run_reference(&entry).and_then(|record| {
                let (boot, rows) = observations.get_or_insert_with(|| (boot_id(), census().ok()));
                let boot = boot.as_ref().map_err(|error| invalid(error.to_string()))?;
                run_disposition(&record, boot, rows.as_deref())
            });
            match disposition {
                Ok(RunDisposition::Remove) => fs::remove_file(entry.path())?,
                Ok(_) => {}
                Err(error) => eprintln!("pkg: retaining reference-unknown run record {name:?}: {error}"),
            }
        }
        Ok(())
    }

    pub fn recover(&self) -> io::Result<()> {
        let install = self.root.join(PENDING_INSTALL);
        if exists(&install)? {
            directory(&install)?;
            recover_pending_tree(&install, None)?;
        }
        let selection = self.root.join(PENDING_SELECTION);
        if exists(&selection)? {
            if !fs::symlink_metadata(&selection)?.is_file() {
                return Err(invalid("unrecognized pending selection; use pkg status and inspect it before recovery"));
            }
            fs::remove_file(selection)?;
            eprintln!("pkg: discarded uncommitted pending selection");
        }
        self.recover_runs()?;
        self.recover_remove()?;
        Ok(())
    }

    pub fn status() -> io::Result<()> {
        let (root, _, _) = Self::paths()?;
        if exists(&root)? {
            directory(&root)?;
            if !format_ready(&root)? {
                println!("pending format; use pkg recover");
                return Ok(());
            }
        }
        let mut clean = true;
        for staging in [PENDING_INSTALL, PENDING_SELECTION, "pending-remove"] {
            if exists(&root.join(staging))? {
                println!("pending {staging}");
                clean = false;
            }
        }
        let runs = root.join("runs");
        if exists(&runs)? {
            for entry in fs::read_dir(runs)? {
                let entry = entry?;
                let name = entry.file_name().into_string().map_err(|_| invalid("reference-unknown run record"))?;
                match read_file(&entry.path(), 512).ok().and_then(|bytes| parse_run(&bytes).ok()) {
                    Some(record) => {
                        println!("{} {} {name}", match record.state { RunState::Starting => "pending-start", RunState::Running => "running" }, record.artifact);
                    }
                    None => println!("reference-unknown {name}"),
                }
                clean = false;
            }
        }
        if clean {
            println!("clean");
        }
        Ok(())
    }
}

fn quota_blocks(capacity: u64, _block: u64) -> io::Result<u64> {
    let quota = capacity / 2;
    #[cfg(not(target_os = "absd"))]
    if let Some(limit) = std::env::var_os("ABSD_PKG_TEST_STORE_BYTES") {
        return Ok(quota.min(
            limit.to_str().and_then(|limit| limit.parse::<u64>().ok())
                .ok_or_else(|| invalid("invalid host test store quota"))? / _block
        ));
    }
    Ok(quota)
}

#[cfg(target_os = "absd")]
fn store_space(_: &Path) -> io::Result<(u64, u64, u64)> {
    let space = absd_runtime::fsd::space()
        .map_err(|code| invalid(format!("package store capacity unavailable ({code})")))?;
    if space.block_bytes == 0 || space.free_blocks > space.data_blocks {
        return Err(invalid("invalid package store capacity"));
    }
    Ok((u64::from(space.block_bytes), u64::from(space.data_blocks), u64::from(space.free_blocks)))
}

#[cfg(not(target_os = "absd"))]
fn store_space(path: &Path) -> io::Result<(u64, u64, u64)> {
    // The Linux rehearsal uses the host filesystem's capacity. Its set_len
    // can create sparse files, whereas the ABSD runtime allocates blocks.
    let result = std::process::Command::new("/bin/df")
        .args(["-P", "-B4096", "--"]).arg(path).env("LC_ALL", "C").output()?;
    let output = std::str::from_utf8(&result.stdout)
        .map_err(|_| invalid("invalid host package store capacity"))?;
    let mut fields = output.lines().last().unwrap_or_default().split_ascii_whitespace().skip(1);
    let capacity = fields.next().and_then(|word| word.parse().ok());
    let free = fields.nth(1).and_then(|word| word.parse().ok());
    match (result.status.success(), capacity, free) {
        (true, Some(capacity), Some(free)) if free <= capacity => Ok((4096, capacity, free)),
        _ => Err(invalid("host package store capacity unavailable")),
    }
}

fn parse_selection(bytes: &[u8]) -> io::Result<Option<(String, Option<String>)>> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("invalid operator selection; use pkg status and inspect the profile"))?;
    let (current, previous) = text.strip_suffix('\n').and_then(|text| text.split_once('\n'))
        .filter(|(current, previous)| hex_id(current) && (previous.is_empty() || hex_id(previous)))
        .ok_or_else(|| invalid("invalid operator selection; use pkg status and inspect the profile"))?;
    if current == previous {
        return Err(invalid("duplicate current and rollback identities; use pkg status and inspect the profile"));
    }
    Ok(Some((current.to_owned(), (!previous.is_empty()).then(|| previous.to_owned()))))
}

#[cfg(target_os = "absd")]
pub(crate) fn publish(from: &Path, to: &Path) -> io::Result<()> {
    std::os::absd::fs::rename_noreplace(from, to)
}

#[cfg(all(target_os = "linux", target_pointer_width = "64", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn publish(from: &Path, to: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    unsafe extern "C" {
        fn syscall(number: isize, ...) -> isize;
    }
    #[cfg(target_arch = "x86_64")]
    const RENAMEAT2: isize = 316;
    #[cfg(target_arch = "aarch64")]
    const RENAMEAT2: isize = 276;
    let from = CString::new(from.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let to = CString::new(to.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let result = unsafe { syscall(RENAMEAT2, -100, from.as_ptr(), -100, to.as_ptr(), 1) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(
    target_os = "absd",
    all(target_os = "linux", target_pointer_width = "64", any(target_arch = "x86_64", target_arch = "aarch64"))
)))]
pub(crate) fn publish(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

fn recover_pending_tree(stage: &Path, removing: Option<&str>) -> io::Result<()> {
    let mut outstanding = vec![(stage.to_path_buf(), 0)];
    let mut entries = Vec::new();
    while let Some((path, depth)) = outstanding.pop() {
        for value in fs::read_dir(&path)? {
            let entry = value?;
            let kind = entry.file_type()?;
            let child = entry.path();
            if depth == 6 || entries.len() == MAX_ENTRIES * 6 || !(kind.is_file() || kind.is_dir()) {
                return Err(invalid("unrecognized pending package tree"));
            }
            if kind.is_dir() {
                outstanding.push((child.clone(), depth + 1));
            }
            entries.push((child, kind.is_dir(), depth));
        }
    }
    let manifest_path = stage.join(MANIFEST);
    // A removal deletes the manifest last. An empty directory is the final
    // intermediate state. Otherwise bind the surviving subset to its identity.
    if !entries.is_empty() && (removing.is_some() || entries.iter().any(|(path, _, _)| path != &manifest_path)) {
        let bytes = read_file(&manifest_path, MAX_MANIFEST)?;
        if removing.is_some_and(|id| digest(&bytes) != id) {
            return Err(invalid("pending removal manifest identity changed"));
        }
        let manifest = Manifest::parse(&bytes)?;
        for (path, is_dir, _) in &entries {
            if path == &manifest_path {
                if *is_dir {
                    return Err(invalid("pending manifest is not a file"));
                }
                continue;
            }
            let recognized = manifest.files.iter().find(|(name, _)| {
                let whole = stage.join(name);
                if *is_dir { whole != *path && whole.starts_with(path) } else { whole == *path }
            });
            let Some((name, hash)) = recognized else {
                return Err(invalid("unrecognized object in pending package tree"));
            };
            if removing.is_some() && !*is_dir && digest_file(path)? != *hash {
                return Err(invalid(format!("pending removal file digest mismatch: {name}")));
            }
        }
    }
    entries.sort_by_key(|(path, _, depth)| (path == &manifest_path, std::cmp::Reverse(*depth)));
    for (path, is_dir, _) in entries {
        if is_dir { fs::remove_dir(path)?; } else { fs::remove_file(path)?; }
    }
    fs::remove_dir(stage)
}


#[cfg(test)]
mod tests {
    use super::*;

    fn record(boot: [u8; 16], state: RunState) -> RunRecord {
        RunRecord { boot, artifact: "ab".repeat(32), state, pid: 44, parent: 7, incarnation: 9, parent_incarnation: Some(5) }
    }

    #[test]
    fn launcher_incarnation_names_the_run_and_legacy_records_still_parse() {
        let current = record([1; 16], RunState::Running);
        assert_eq!(parse_run(&run_bytes(&current)).unwrap(), current);
        let reused = RunRecord { parent_incarnation: Some(6), ..record([1; 16], RunState::Running) };
        assert_ne!(run_id(&current), run_id(&reused));
        let legacy = RunRecord { parent_incarnation: None, ..record([1; 16], RunState::Running) };
        let bytes = run_bytes(&legacy);
        assert!(bytes.starts_with(b"v1\n"));
        assert_eq!(parse_run(&bytes).unwrap(), legacy);
        assert_eq!(run_id(&legacy), format!("0101010101010101-7-{}", &"ab".repeat(8)));
        assert_ne!(run_id(&legacy), run_id(&current));
        let zero = String::from_utf8(run_bytes(&current)).unwrap().replace("parent-incarnation 5", "parent-incarnation 0");
        assert!(parse_run(zero.as_bytes()).is_err());
        let mislabelled = String::from_utf8(run_bytes(&current)).unwrap().replacen("v2", "v1", 1);
        assert!(parse_run(mislabelled.as_bytes()).is_err());
    }

    fn live(pid: u64, parent: u64, incarnation: u64) -> CensusRow {
        CensusRow { pid, parent, incarnation, state: 4 }
    }

    #[test]
    fn refused_launch_keeps_references_for_live_children_and_unknown_census() {
        let child = |parent, state, incarnation| CensusRow { pid: 19, parent, state, incarnation };
        let parent = 11;
        assert!(no_live_children(&[], parent).unwrap());
        assert!(no_live_children(&[child(12, 1, 5)], parent).unwrap());
        for state in [1, 2, 3, 4, 8] {
            assert!(!no_live_children(&[child(parent, state, 5)], parent).unwrap());
        }
        for state in [5, 6, 7] {
            assert!(no_live_children(&[child(parent, state, 5)], parent).unwrap());
        }
        assert!(no_live_children(&[child(parent, 0, 5)], parent).is_err());
        assert!(no_live_children(&[child(parent, 1, 0)], parent).is_err());
    }

    #[test]
    fn exact_live_incarnation_retains_and_exit_or_pid_reuse_collects() {
        let boot = [3; 16];
        let current = record(boot, RunState::Running);
        assert!(matches!(run_disposition(&current, &boot, Some(&[live(44, 7, 9)])), Ok(RunDisposition::Running)));
        assert!(matches!(run_disposition(&current, &boot, Some(&[])), Ok(RunDisposition::Remove)));
        assert!(matches!(run_disposition(&current, &boot, Some(&[live(44, 7, 10)])), Ok(RunDisposition::Remove)));
        let adopted = run_disposition(&current, &boot, Some(&[live(44, 1, 9)]));
        assert!(matches!(adopted, Ok(RunDisposition::Running)));
        let duplicate = run_disposition(&current, &boot, Some(&[live(44, 1, 9), live(44, 7, 9)]));
        assert!(duplicate.is_err());
    }

    #[test]
    fn reaped_starting_run_is_collected() {
        let root = std::env::temp_dir().join(format!("absd-pkg-store-finish-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir_all(root.join("runs")).unwrap();
        let store = Store { root: root.clone(), artifacts: root.join("artifacts"), profiles: root.join("profiles"), _lock: None };
        let id = store.start_run(&"ab".repeat(32)).unwrap();
        assert!(store.finish_run(&id).unwrap());
        assert!(!root.join("runs").join(id).exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn another_boot_is_stale_but_same_boot_starting_is_pending() {
        let boot = [4; 16];
        assert!(matches!(run_disposition(&record([5; 16], RunState::Running), &boot, None), Ok(RunDisposition::Remove)));
        assert!(matches!(run_disposition(&record(boot, RunState::Starting), &boot, Some(&[])), Ok(RunDisposition::PendingStart)));
    }

    #[test]
    fn unavailable_census_or_missing_incarnation_fails_closed() {
        let boot = [6; 16];
        let current = record(boot, RunState::Running);
        assert!(run_disposition(&current, &boot, None).is_err());
        let malformed = CensusRow { incarnation: 0, ..live(99, 1, 9) };
        assert!(run_disposition(&current, &boot, Some(&[malformed, live(44, 7, 9)])).is_err());
        let terminal = CensusRow { state: 5, ..live(44, 7, 9) };
        assert!(matches!(run_disposition(&current, &boot, Some(&[terminal])), Ok(RunDisposition::Remove)));
        let terminating = CensusRow { state: 8, ..live(44, 7, 9) };
        assert!(matches!(run_disposition(&current, &boot, Some(&[terminating])), Ok(RunDisposition::Running)));
    }

    #[cfg(all(target_os = "linux", target_pointer_width = "64", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn publish_moves_files_and_directories_and_preserves_existing_destinations() {
        let root = std::env::temp_dir().join(format!("absd-pkg-publish-kinds-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir(&root).unwrap();
        for directory in [false, true] {
            let from = root.join(if directory { "from-dir" } else { "from-file" });
            let to = root.join(if directory { "to-dir" } else { "to-file" });
            if directory {
                fs::create_dir(&from).unwrap();
                fs::write(from.join("payload"), b"published").unwrap();
            } else {
                fs::write(&from, b"published").unwrap();
            }
            publish(&from, &to).unwrap();
            assert!(!from.exists());
            if directory {
                assert_eq!(fs::read(to.join("payload")).unwrap(), b"published");
            } else {
                assert_eq!(fs::read(&to).unwrap(), b"published");
            }
            let rival = root.join("rival");
            if directory {
                fs::create_dir(&rival).unwrap();
                fs::write(rival.join("payload"), b"replacement").unwrap();
            } else {
                fs::write(&rival, b"replacement").unwrap();
            }
            assert_eq!(publish(&rival, &to).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            if directory {
                assert_eq!(fs::read(to.join("payload")).unwrap(), b"published");
            } else {
                assert_eq!(fs::read(&to).unwrap(), b"published");
            }
            if directory {
                fs::remove_dir_all(&rival).unwrap();
            } else {
                fs::remove_file(&rival).unwrap();
            }
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(all(target_os = "linux", target_pointer_width = "64", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn publish_preserves_a_concurrently_created_destination() {
        let root = std::env::temp_dir().join(format!("absd-pkg-publish-race-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir(&root).unwrap();
        let from = root.join("from");
        let to = root.join("to");
        for _ in 0..1000 {
            fs::write(&from, b"staged").unwrap();
            let barrier = std::sync::Barrier::new(2);
            let (sender, receiver) = std::sync::mpsc::channel();
            std::thread::scope(|scope| {
                let barrier = &barrier;
                let to = &to;
                let from = &from;
                let creator = sender.clone();
                let creator_thread = scope.spawn(move || {
                    barrier.wait();
                    fs::write(to, b"winner").unwrap();
                    creator.send("creator").unwrap();
                });
                let result = scope.spawn(move || {
                    barrier.wait();
                    let result = publish(from, to);
                    sender.send("publisher").unwrap();
                    result
                })
                .join()
                .unwrap();
                let first = receiver.recv().unwrap();
                match result {
                    Ok(()) => assert!(!from.exists()),
                    Err(ref error) => assert_eq!(error.kind(), io::ErrorKind::AlreadyExists),
                }
                creator_thread.join().unwrap();
                assert_eq!(fs::read(&to).unwrap(), b"winner", "first={first} result={result:?}");
            });
            fs::remove_file(&to).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }
}
