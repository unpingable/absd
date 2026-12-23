//! Personal data only. A history entry carries bytes and provenance, never
//! a grant. Authorization belongs to the request dispatcher at time of use.
use crate::proto::{normalize, within};
use absd_fs::{Device, Error, Fs, Kind, OpenFlags};
use alloc::{collections::BTreeMap, vec, vec::Vec};
use sha2::{Digest, Sha256};

pub(crate) const HOME: &[u8] = b"/home/operator";
const MAGIC: &[u8] = b"ABSD-personal-1\n";
const MAX_BYTES: usize = 256 * 1024;
// Small legacy versions stay inline. A larger file is copied only once,
// in bounded chunks. The private index binds its length and SHA-256.
// A digest never confers authority to access an object.
#[derive(Debug, PartialEq, Eq, Clone)]
enum Data {
    Inline(Vec<u8>),
    External(usize, [u8; 32]),
}
impl Data {
    fn size(&self) -> usize {
        match self {
            Self::Inline(b) => b.len(),
            Self::External(n, _) => *n,
        }
    }
    fn digest(&self) -> [u8; 32] {
        match self {
            Self::Inline(b) => Sha256::digest(b).into(),
            Self::External(_, d) => *d,
        }
    }
    fn name(&self) -> String {
        let mut s = String::from("/var/personal-history/data-");
        for b in self.digest() {
            write!(s, "{b:02x}").unwrap();
        }
        s
    }
    fn verify<D: Device>(&self, fs: &mut Fs<D>) -> Result<(), Error> {
        if let Self::External(n, d) = self {
            let (_, actual) = readback(fs, self.name().as_bytes(), *n).map_err(|e| match e {
                Error::NotFound | Error::IsDir | Error::NoSpace => BAD,
                other => other,
            })?;
            if actual.size() != *n || actual.digest() != *d {
                return Err(BAD);
            }
        }
        Ok(())
    }
    fn stage<D: Device>(&self, fs: &mut Fs<D>, dest: &[u8]) -> Result<(), Error> {
        match self {
            Self::Inline(bytes) => fs.replace_file(dest, bytes)?,
            Self::External(n, _) => {
                copy(fs, self.name().as_bytes(), dest, *n)?;
            }
        }
        fs.sync()?;
        let (_, actual) = readback(fs, dest, self.size())?;
        if actual.size() != self.size() || actual.digest() != self.digest() {
            return Err(BAD);
        }
        Ok(())
    }
}
const PIECE: usize = 32 * 1024;
fn snapshot<D: Device>(
    fs: &mut Fs<D>,
    path: &[u8],
    budget: usize,
    left: usize,
) -> Result<(u64, Data), Error> {
    if budget <= MAX_BYTES {
        let (serial, b) = read(fs, path, left)?;
        Ok((serial, Data::Inline(b)))
    } else {
        scan(fs, path, left, None)
    }
}
// A previous scan or a successful write can satisfy ordinary reads out
// of RAM. Recheck saved and staged payloads against the device instead.
fn readback<D: Device>(
    fs: &mut Fs<D>,
    path: &[u8],
    limit: usize,
) -> Result<(u64, Data), Error> {
    fs.invalidate_file_cache(path)?;
    scan(fs, path, limit, None)
}
fn scan<D: Device>(
    fs: &mut Fs<D>,
    path: &[u8],
    limit: usize,
    sink: Option<u64>,
) -> Result<(u64, Data), Error> {
    let stat = fs.stat(path)?;
    if stat.kind != Kind::File {
        return Err(Error::IsDir);
    }
    let n = usize::try_from(stat.size).map_err(|_| Error::NoSpace)?;
    if n > limit {
        return Err(Error::NoSpace);
    }
    if n <= PIECE && sink.is_none() {
        let (serial, bytes) = read(fs, path, limit)?;
        return Ok((serial, Data::Inline(bytes)));
    }
    let file = fs.open(
        path,
        OpenFlags {
            read: true,
            ..Default::default()
        },
    )?;
    let result = (|| {
        let mut chunk = vec![0; PIECE];
        let mut hash = Sha256::new();
        for start in (0..n).step_by(PIECE) {
            let bytes = &mut chunk[..PIECE.min(n - start)];
            if fs.read_at(file, start as u64, bytes)? != bytes.len() {
                return Err(BAD);
            }
            hash.update(&*bytes);
            if let Some(out) = sink
                && fs.write_at(out, start as u64, bytes)? != bytes.len()
            {
                return Err(Error::NoSpace);
            }
        }
        Ok((stat.serial, Data::External(n, hash.finalize().into())))
    })();
    fs.close(file)?;
    result
}
fn copy<D: Device>(fs: &mut Fs<D>, source: &[u8], dest: &[u8], size: usize) -> Result<(), Error> {
    fs.replace_file(dest, b"")?;
    let out = fs.open(
        dest,
        OpenFlags {
            write: true,
            ..Default::default()
        },
    )?;
    let result = scan(fs, source, size, Some(out));
    fs.close(out)?;
    result.map(|_| ())
}
const UPLOAD: &[u8] = b"/var/personal-history/upload";
fn save_data<D: Device>(fs: &mut Fs<D>, path: &[u8], data: &Data) -> Result<(), Error> {
    if let Data::External(n, d) = data {
        let name = data.name();
        match fs.stat(name.as_bytes()) {
            Ok(_) => return data.verify(fs),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
        copy(fs, path, UPLOAD, *n)?;
        fs.sync()?;
        let (_, check) = readback(fs, UPLOAD, *n)?;
        if check.digest() != *d || check.size() != *n {
            return Err(BAD);
        }
        fs.rename(UPLOAD, name.as_bytes(), true)?;
        fs.sync()?;
    }
    Ok(())
}

const V2: &[u8] = b"ABSD-personal-2\n";
const BUDGET: usize = 32 * 1024 * 1024;
const EXTERNAL: u64 = 1 << 63;
const MAX_ROWS: usize = 64;
const MAX_ROOTS: usize = 8;
const MAX_LABEL: usize = 32;
const BAD: Error = Error::Corrupt("invalid personal history");

fn eligible(path: &[u8]) -> bool {
    if path == HOME || !within(path, HOME) || normalize(path).as_deref() != Some(path) {
        return false;
    }
    path[HOME.len() + 1..].split(|&c| c == b'/').all(|name| {
        let n = name.to_ascii_lowercase();
        !n.starts_with(b".")
            && !n.iter().any(u8::is_ascii_control)
            && !matches!(
                &n[..],
                b"cache"
                    | b"caches"
                    | b"credentials"
                    | b"authorized_keys"
                    | b"known_hosts"
                    | b"secrets"
                    | b"startup"
                    | b"id_rsa"
                    | b"id_ed25519"
                    | b"id_ecdsa"
                    | b"id_dsa"
            )
            && ![b".key".as_slice(), b".pem", b".p12", b".pfx"]
                .iter()
                .any(|suffix| n.ends_with(suffix))
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Version {
    point: u64,
    label: Vec<u8>,
    path: Vec<u8>,
    serial: u64,
    bytes: Data,
}
#[derive(Debug, PartialEq, Eq)]
struct History {
    fs_id: u64,
    last: u64,
    limit: usize,
    count: usize,
    roots: Vec<Vec<u8>>,
    rows: Vec<Version>,
}
fn valid_label(label: &[u8]) -> bool {
    label.len() <= MAX_LABEL
        && label
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(c))
}
fn number(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_le_bytes())
}
fn field(out: &mut Vec<u8>, data: &[u8]) {
    number(out, data.len() as u64);
    out.extend_from_slice(data)
}
fn take_number(input: &mut &[u8]) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        input
            .split_off(..8)
            .ok_or(BAD)?
            .try_into()
            .map_err(|_| BAD)?,
    ))
}
fn take_field(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(take_number(input)?).map_err(|_| BAD)?;
    Ok(input.split_off(..n).ok_or(BAD)?.to_vec())
}
impl History {
    fn new(fs_id: u64) -> Self {
        Self {
            fs_id,
            last: 0,
            limit: 64 * 1024,
            count: 16,
            roots: vec![b"/home/operator/Documents".to_vec()],
            rows: vec![],
        }
    }
    fn automatic(&self, path: &[u8]) -> bool {
        self.roots
            .iter()
            .any(|root| path != root && within(path, root))
            && eligible(path)
    }
    fn shared_external_valid(&self) -> bool {
        let mut lengths = BTreeMap::new();
        for row in &self.rows {
            if let Data::External(n, digest) = row.bytes
                && lengths.insert(digest, n).is_some_and(|old| old != n)
            {
                return false;
            }
        }
        true
    }
    fn used(&self) -> usize {
        let external = self
            .rows
            .iter()
            .filter_map(|r| match r.bytes {
                Data::External(n, digest) => Some((digest, n)),
                _ => None,
            })
            .collect::<BTreeMap<_, _>>();
        self.encode().len() + external.values().sum::<usize>()
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = if self.limit > MAX_BYTES
            || self
                .rows
                .iter()
                .any(|r| matches!(r.bytes, Data::External(..)))
        {
            V2
        } else {
            MAGIC
        }
        .to_vec();
        for n in [
            self.fs_id,
            self.last,
            self.limit as u64,
            self.count as u64,
            self.roots.len() as u64,
        ] {
            number(&mut out, n)
        }
        for root in &self.roots {
            field(&mut out, root)
        }
        for r in &self.rows {
            number(&mut out, r.point);
            number(&mut out, r.serial);
            field(&mut out, &r.label);
            field(&mut out, &r.path);
            match &r.bytes {
                Data::Inline(b) => field(&mut out, b),
                Data::External(n, d) => {
                    out.extend_from_slice(&(EXTERNAL | *n as u64).to_le_bytes());
                    out.extend_from_slice(d);
                }
            }
        }
        let digest = Sha256::digest(&out);
        out.extend_from_slice(&digest);
        out
    }
    fn decode(bytes: &[u8], fs_id: u64) -> Result<Self, Error> {
        if bytes.len() > MAX_BYTES || bytes.len() < 32 {
            return Err(BAD);
        }
        let (body, sum) = bytes.split_at(bytes.len() - 32);
        if &Sha256::digest(body)[..] != sum {
            return Err(BAD);
        }
        let v2 = body.starts_with(V2);
        let mut input = body.strip_prefix(if v2 { V2 } else { MAGIC }).ok_or(BAD)?;
        if take_number(&mut input)? != fs_id {
            return Err(BAD);
        }
        let last = take_number(&mut input)?;
        let limit = usize::try_from(take_number(&mut input)?).map_err(|_| BAD)?;
        let count = usize::try_from(take_number(&mut input)?).map_err(|_| BAD)?;
        let n = take_number(&mut input)?;
        if !(1024..=BUDGET).contains(&limit)
            || bytes.len() > limit
            || !(1..=MAX_ROWS).contains(&count)
            || n > MAX_ROOTS as u64
        {
            return Err(BAD);
        }
        let mut h = Self {
            fs_id,
            last,
            limit,
            count,
            roots: vec![],
            rows: vec![],
        };
        for _ in 0..n {
            let root = take_field(&mut input)?;
            if !eligible(&root) || h.roots.contains(&root) {
                return Err(BAD);
            }
            h.roots.push(root);
        }
        while !input.is_empty() {
            let point = take_number(&mut input)?;
            let serial = take_number(&mut input)?;
            let label = take_field(&mut input)?;
            let path = take_field(&mut input)?;
            let mut probe = input;
            let tag = take_number(&mut probe)?;
            let bytes = if v2 && tag & EXTERNAL != 0 {
                let n = usize::try_from(tag ^ EXTERNAL).map_err(|_| BAD)?;
                if n <= PIECE || n > limit || probe.len() < 32 {
                    return Err(BAD);
                }
                input = &probe[32..];
                Data::External(n, probe[..32].try_into().unwrap())
            } else {
                Data::Inline(take_field(&mut input)?)
            };
            if h.rows.len() >= count
                || point == 0
                || point > last
                || serial == 0
                || !valid_label(&label)
                || !eligible(&path)
                || h.rows.iter().any(|r| {
                    r.point > point
                        || (r.point == point
                            && (label.is_empty() || label != r.label || path == r.path))
                        || (!label.is_empty() && label == r.label && point != r.point)
                })
            {
                return Err(BAD);
            }
            h.rows.push(Version {
                point,
                serial,
                label,
                path,
                bytes,
            });
        }
        if !h.shared_external_valid() || h.used() > limit || h.encode() != bytes {
            return Err(BAD);
        }
        Ok(h)
    }
}

impl History {
    // Mutate only the disposable working copy. Persist once the complete
    // group fits. Named points cannot be evicted by later automatic saves.
    fn append(&mut self, label: &[u8], files: Vec<(Vec<u8>, u64, Data)>) -> Result<(), Error> {
        if files.is_empty()
            || files.len() > self.count
            || (label.is_empty() && files.len() != 1)
            || !valid_label(label)
        {
            return Err(Error::Invalid);
        }
        if !label.is_empty() && self.rows.iter().any(|r| r.label == label) {
            return Err(Error::Exists);
        }
        let point = self.last.checked_add(1).ok_or(Error::NoSpace)?;
        let old_len = self.rows.len();
        for (path, serial, bytes) in files {
            if !eligible(&path)
                || serial == 0
                || self.rows.iter().any(|r| r.point == point && r.path == path)
            {
                return Err(Error::Invalid);
            }
            if label.is_empty() {
                if !self.automatic(&path) {
                    return Err(Error::Denied);
                }
                if self
                    .rows
                    .iter()
                    .rev()
                    .find(|r| r.path == path && r.label.is_empty())
                    .is_some_and(|r| r.serial == serial && r.bytes == bytes)
                {
                    return Ok(());
                }
            }
            self.rows.push(Version {
                point,
                label: label.to_vec(),
                path,
                serial,
                bytes,
            });
        }
        if !self.shared_external_valid() {
            self.rows.truncate(old_len);
            return Err(Error::Invalid);
        }
        self.last = point;
        while self.rows.len() > self.count
            || self.used() > self.limit
            || self.encode().len() > MAX_BYTES
        {
            let index = self
                .rows
                .iter()
                .position(|r| r.label.is_empty() && r.point != point)
                .ok_or(Error::NoSpace)?;
            self.rows.remove(index);
        }
        Ok(())
    }
}

// This private directory is outside all interactive and application mounts.
// Keep replacement scratch files here too. A missing directory on upgrade
// means no opt-in. A missing record inside an enabled store is an error.
pub(crate) const DIR: &[u8] = b"/var/personal-history";
pub(crate) const INITIAL: &[u8] = b"/var/personal-history.new";
const FIRST: &[u8] = b"/var/personal-history.new/versions";
const STORE: &[u8] = b"/var/personal-history/versions";

fn read<D: Device>(fs: &mut Fs<D>, path: &[u8], limit: usize) -> Result<(u64, Vec<u8>), Error> {
    let attr = fs.stat(path)?;
    if attr.kind != Kind::File {
        return Err(Error::IsDir);
    }
    if attr.size > limit as u64 {
        return Err(Error::NoSpace);
    }
    let mut bytes = vec![0; attr.size as usize];
    let h = fs.open(
        path,
        OpenFlags {
            read: true,
            ..Default::default()
        },
    )?;
    let result = fs.read_at(h, 0, &mut bytes);
    fs.close(h)?;
    if result? != bytes.len() {
        return Err(BAD);
    }
    Ok((attr.serial, bytes))
}

fn load<D: Device>(fs: &mut Fs<D>) -> Result<Option<History>, Error> {
    load_index(fs, true)
}

fn load_index<D: Device>(fs: &mut Fs<D>, fresh: bool) -> Result<Option<History>, Error> {
    match fs.stat(DIR) {
        Err(Error::NotFound) => return Ok(None),
        Ok(attr) if attr.kind == Kind::Dir => {}
        Ok(_) => return Err(BAD),
        Err(e) => return Err(e),
    }
    // The index itself carries inline versions. Its checksum is useful
    // only if we read the stored bytes before relying on those versions.
    let missing = |e| if e == Error::NotFound { BAD } else { e };
    if fresh {
        fs.invalidate_file_cache(STORE).map_err(missing)?;
    }
    let (_, bytes) = read(fs, STORE, MAX_BYTES).map_err(missing)?;
    History::decode(&bytes, fs.fs_id()).map(Some)
}

pub(crate) struct Prepared {
    initial: bool,
}
const NEXT: &[u8] = b"/var/personal-history/next";
impl Prepared {
    pub(crate) fn publish<D: Device>(self, fs: &mut Fs<D>) -> Result<(), Error> {
        if self.initial {
            fs.rename(INITIAL, DIR, true)
        } else {
            fs.rename(NEXT, STORE, false)
        }
    }
}

fn persist<D: Device>(fs: &mut Fs<D>, history: &History) -> Result<(), Error> {
    prepare(fs, history)?.publish(fs)?;
    fs.sync()
}

fn prepare<D: Device>(fs: &mut Fs<D>, history: &History) -> Result<Prepared, Error> {
    let bytes = history.encode();
    if history.used() > history.limit || bytes.len() > MAX_BYTES {
        return Err(Error::NoSpace);
    }
    History::decode(&bytes, fs.fs_id())?;
    let initial = match fs.stat(DIR) {
        Ok(_) => false,
        Err(Error::NotFound) => true,
        Err(e) => return Err(e),
    };
    if initial {
        // As for the recovery ledger, only the final rename publishes
        // enrollment. Reuse a private staging directory after a cut.
        match fs.stat(INITIAL) {
            Err(Error::NotFound) => fs.mkdir(INITIAL)?,
            Ok(a) if a.kind == Kind::Dir => {}
            Ok(_) => return Err(BAD),
            Err(e) => return Err(e),
        }
    }
    if !initial {
        let old = load(fs)?.ok_or(BAD)?;
        reclaim(fs, &old)?;
        if old.last < history.last {
            for row in history.rows.iter().filter(|r| r.point > old.last) {
                save_data(fs, &row.path, &row.bytes)?;
            }
        }
    }
    let path = if initial { FIRST } else { NEXT };
    fs.replace_file(path, &bytes)?;
    fs.sync()?;
    fs.invalidate_file_cache(path)?;
    if read(fs, path, MAX_BYTES)?.1 != bytes {
        return Err(BAD);
    }
    Ok(Prepared { initial })
}

pub(crate) fn capture<D: Device>(fs: &mut Fs<D>, path: &[u8]) -> Result<(), Error> {
    if !eligible(path) {
        return Ok(());
    }
    let Some(mut h) = load(fs)? else {
        return Ok(());
    };
    if !h.automatic(path) {
        return Ok(());
    }
    match fs.stat(path) {
        Err(Error::NotFound) => return Ok(()),
        Ok(a) if a.kind != Kind::File || a.size == 0 => return Ok(()),
        Ok(_) => {}
        Err(e) => return Err(e),
    }
    let (serial, bytes) = snapshot(fs, path, h.limit, h.limit)?;
    let old = h.last;
    h.append(b"", vec![(path.to_vec(), serial, bytes)])?;
    if old == h.last {
        // An abandoned edit may already have published this preimage.
        // The live file might now be its only remaining intact copy.
        return h
            .rows
            .iter()
            .rev()
            .find(|r| r.path == path && r.label.is_empty())
            .ok_or(BAD)?
            .bytes
            .verify(fs);
    }
    persist(fs, &h)
}

#[cfg(test)]
pub(crate) fn test_persistence<D: Device>(fs: &mut Fs<D>) {
    const FILE: &[u8] = b"/home/operator/Documents/report";
    fs.mkdir(b"/var").unwrap();
    fs.mkdir(HOME).unwrap();
    fs.mkdir(b"/home/operator/Documents").unwrap();
    fs.replace_file(FILE, b"saved text").unwrap();
    capture(fs, FILE).unwrap();
    assert_eq!(load(fs).unwrap(), None);
    fs.mkdir(INITIAL).unwrap();
    fs.replace_file(FIRST, b"interrupted").unwrap();
    capture(fs, FILE).unwrap();
    assert_eq!(load(fs).unwrap(), None);
    persist(fs, &History::new(fs.fs_id())).unwrap();
    fs.set_deferred_commits(true);
    capture(fs, FILE).unwrap();
    assert!(!fs.pending());
    let saved = load(fs).unwrap().unwrap();
    assert_eq!(saved.rows[0].bytes, Data::Inline(b"saved text".to_vec()));
    capture(fs, FILE).unwrap();
    assert_eq!(load(fs).unwrap().unwrap(), saved);
    fs.unlink(FILE).unwrap();
    fs.sync().unwrap();
}

#[cfg(test)]
pub(crate) fn test_reboot<D: Device>(fs: &mut Fs<D>) {
    let saved = load(fs).unwrap().unwrap();
    assert_eq!(saved.rows.len(), 1);
    assert_eq!(saved.rows[0].bytes, Data::Inline(b"saved text".to_vec()));
    assert_eq!(fs.stat(&saved.rows[0].path), Err(Error::NotFound));
    fs.replace_file(STORE, b"broken").unwrap();
    assert_eq!(load(fs), Err(BAD));
}

#[cfg(test)]
pub(crate) fn versions<D: Device>(fs: &mut Fs<D>) -> Vec<Vec<u8>> {
    load(fs)
        .unwrap()
        .unwrap()
        .rows
        .into_iter()
        .map(|v| match v.bytes {
            Data::Inline(b) => b,
            x => read(fs, x.name().as_bytes(), BUDGET).unwrap().1,
        })
        .collect()
}

pub fn provision<D: Device>(fs: &mut Fs<D>) -> Result<(), Error> {
    fs.mkdir(b"/home/operator/Documents")?;
    let mut h = History::new(fs.fs_id());
    h.limit = 8 * 1024 * 1024;
    h.count = 64;
    persist(fs, &h)
}

use alloc::{format, string::String};
use core::fmt::Write;

fn decimal(value: &[u8]) -> Result<usize, Error> {
    core::str::from_utf8(value)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Invalid)
}
fn display(value: &[u8]) -> Result<&str, Error> {
    core::str::from_utf8(value).map_err(|_| Error::Invalid)
}
pub(crate) enum Outcome {
    Reply(Vec<u8>),
    Restore(Vec<u8>),
    Repair(Vec<u8>),
    Publish(Prepared, Vec<u8>),
}
pub(crate) const STAGED: &[u8] = b"/var/personal-history/restore";
fn reply(text: String) -> Result<Outcome, Error> {
    if text.len() > crate::proto::MAX_IO {
        return Err(Error::NoSpace);
    }
    Ok(Outcome::Reply(text.into_bytes()))
}

// Caller must own the entire unshadowed, writable personal namespace. No
// historical entry authorizes a request. No client-supplied arbitrary paths
// are used for writes; restoration is only to the recorded personal path.
pub(crate) fn request<D: Device>(fs: &mut Fs<D>, body: &[u8]) -> Result<Outcome, Error> {
    if body.len() > 16384 || body.iter().filter(|&&b| b == 0).count() > MAX_ROWS + 1 {
        return Err(Error::Invalid);
    }
    let fields: Vec<_> = body.split(|&b| b == 0).collect();
    // Continuation pages cannot publish a change. Avoid rereading the
    // whole index from disk for every 32 KiB of an already checked stream.
    let continuation = matches!(fields.as_slice(), [b"page", _, _, offset]
        if decimal(offset).is_ok_and(|n| n > 0));
    let mut h = match load_index(fs, !continuation)? {
        Some(h) => h,
        None if fields.as_slice() == [b"status"] => {
            return reply(
                "Personal history is off. Use versions enable DIRECTORY to start.\n".into(),
            );
        }
        None if matches!(fields.as_slice(),[b"enable",path] if eligible(path)) => {
            let mut h = History::new(fs.fs_id());
            h.roots.clear();
            h
        }
        None => return Err(Error::NotFound),
    };
    let mut text = String::new();
    match fields.as_slice() {
        [b"reclaim"] => {
            reclaim(fs, &h)?;
            fs.sync()?;
            return reply("Removed unused history data and interrupted copies. Saved versions are unchanged.\n".into());
        }
        [b"repair", number, path] => {
            let point = decimal(number)? as u64;
            let row = h
                .rows
                .iter()
                .find(|r| r.point == point && r.path == *path)
                .ok_or(Error::NotFound)?;
            match row.bytes.verify(fs) {
                Ok(()) => return reply("Saved contents are intact. No change made.\n".into()),
                Err(BAD) => {}
                Err(e) => return Err(e),
            }
            let attr = fs.stat(path)?;
            if attr.kind != Kind::File
                || attr.size != row.bytes.size() as u64
                || scan(fs, path, row.bytes.size(), None)?.1 != row.bytes
            {
                return Err(Error::WouldBlock);
            }
            reclaim(fs, &h)?;
            copy(fs, path, STAGED, row.bytes.size())?;
            fs.sync()?;
            if readback(fs, STAGED, row.bytes.size())?.1 != row.bytes {
                return Err(BAD);
            }
            return Ok(Outcome::Repair(row.bytes.name().into_bytes()));
        }
        [b"status"] => {
            writeln!(text,"Personal history\n\n  Versions  {} of {}\n  Storage   {} of {} bytes\n\nAutomatic directories",h.rows.len(),h.count,h.used(),h.limit).unwrap();
            if h.roots.is_empty() {
                text.push_str("  None\n")
            }
            for path in &h.roots {
                writeln!(text, "  {}", display(path)?).unwrap()
            }
            text.push_str(
                "\nOldest automatic versions expire first. Named points stay until removed.\n",
            );
            return reply(text);
        }
        [b"list"] | [b"list", _] => {
            for row in h.rows.iter().rev() {
                if fields.len() == 2 && fields[1] != row.path && fields[1] != row.label {
                    continue;
                }
                let label = if row.label.is_empty() {
                    "automatic"
                } else {
                    display(&row.label)?
                };
                writeln!(
                    text,
                    "  {}  {}  {} bytes  {}",
                    row.point,
                    label,
                    row.bytes.size(),
                    display(&row.path)?
                )
                .unwrap();
            }
            if text.is_empty() {
                text.push_str("No matching versions.\n")
            }
            return reply(text);
        }
        [b"enable", root] if eligible(root) => {
            if fs.stat(root)?.kind != Kind::Dir {
                return Err(Error::NotDir);
            }
            if h.roots.iter().any(|p| within(p, root) || within(root, p)) {
                return Err(Error::Exists);
            }
            if h.roots.len() >= MAX_ROOTS {
                return Err(Error::NoSpace);
            }
            h.roots.push(root.to_vec());
        }
        [b"disable", root] => {
            let i = h
                .roots
                .iter()
                .position(|p| p == root)
                .ok_or(Error::NotFound)?;
            h.roots.remove(i);
        }
        [b"limits", count, bytes] => {
            h.count = decimal(count)?;
            h.limit = decimal(bytes)?;
            if !(1..=MAX_ROWS).contains(&h.count) || !(1024..=BUDGET).contains(&h.limit) {
                return Err(Error::Invalid);
            }
            if h.rows.len() > h.count {
                return Err(Error::NoSpace);
            }
        }
        [b"save", label, paths @ ..] if !label.is_empty() && !paths.is_empty() => {
            let mut files = Vec::new();
            let mut left = h.limit;
            for &path in paths {
                if !eligible(path) {
                    return Err(Error::Denied);
                }
                let (serial, bytes) = snapshot(fs, path, h.limit, left)?;
                left -= bytes.size();
                files.push((path.to_vec(), serial, bytes));
            }
            h.append(label, files)?;
            writeln!(text, "Saved point {} as {}.", h.last, display(label)?).unwrap();
        }
        [b"purge" | b"drop", _] | [b"purge" | b"drop", _, _] => {
            let purge = fields[0] == b"purge";
            let target = fields[1];
            if target.is_empty() || (purge && !eligible(target)) {
                return Err(Error::Invalid);
            }
            let mut digest = Sha256::new();
            digest.update(h.encode());
            digest.update(fields[0]);
            digest.update(target);
            let token = format!("{:x}", digest.finalize());
            let selected = |r: &Version| {
                if purge {
                    r.path == target
                } else {
                    r.label == target
                }
            };
            let mut count = 0;
            for r in h.rows.iter().filter(|r| selected(r)) {
                count += 1;
                writeln!(
                    text,
                    "  {}  {}  {} bytes  {}",
                    r.point,
                    display(&r.label)?,
                    r.bytes.size(),
                    display(&r.path)?
                )
                .unwrap();
            }
            if count == 0 {
                return Err(Error::NotFound);
            }
            if fields.len() == 2 {
                return reply(format!(
                    "Remove {count} retained entries?\n{text}Confirmation token\n{token}\n"
                ));
            }
            if fields[2] != token.as_bytes() {
                return Err(Error::WouldBlock);
            }
            h.rows.retain(|r| !selected(r));
            text = format!("Removed {count} retained entries. No forensic erasure.\n");
        }
        [b"preview", _, _] | [b"restore", _, _, _] | [b"show", _, _] | [b"page", _, _, _] | [b"digest", _, _] => {
            let path = fields[2];
            let point = decimal(fields[1])? as u64;
            let row = h
                .rows
                .iter()
                .find(|r| r.point == point && r.path == path)
                .ok_or(Error::NotFound)?;
            if fields[0] == b"digest" {
                return Ok(Outcome::Reply(row.bytes.digest().to_vec()));
            }
            if fields[0] == b"page" {
                // The sole consumer is versions show. It authenticates the
                // complete assembled object before emitting any bytes.
                let offset = decimal(fields[3])?;
                let len = row.bytes.size();
                if offset > len || offset % PIECE != 0 {
                    return Err(Error::Invalid);
                }
                let end = (offset + PIECE).min(len);
                let mut out = vec![u8::from(end < len)];
                match &row.bytes {
                    Data::Inline(b) => out.extend_from_slice(&b[offset..end]),
                    x => {
                        let file = fs.open(
                            x.name().as_bytes(),
                            OpenFlags {
                                read: true,
                                ..Default::default()
                            },
                        )?;
                        out.resize(1 + end - offset, 0);
                        let n = fs.read_at(file, offset as u64, &mut out[1..]);
                        fs.close(file)?;
                        if n? != end - offset {
                            return Err(BAD);
                        }
                    }
                }
                return Ok(Outcome::Reply(out));
            }
            row.bytes.verify(fs)?;
            if fields[0] == b"show" {
                if row.bytes.size() > crate::proto::MAX_IO {
                    return Err(Error::NoSpace);
                }
                return Ok(Outcome::Reply(match &row.bytes {
                    Data::Inline(b) => b.clone(),
                    x => read(fs, x.name().as_bytes(), crate::proto::MAX_IO)?.1,
                }));
            }
            let mut digest = Sha256::new();
            digest.update(h.encode());
            digest.update(point.to_le_bytes());
            digest.update((path.len() as u64).to_le_bytes());
            digest.update(path);
            let current = match snapshot(fs, path, h.limit, h.limit) {
                Ok((serial, bytes)) => {
                    if fs.stat(path)?.readonly {
                        return Err(Error::Denied);
                    }
                    digest.update(serial.to_le_bytes());
                    digest.update(bytes.digest());
                    writeln!(
                        text,
                        "Current file   {} bytes ({})",
                        bytes.size(),
                        if bytes.digest() == row.bytes.digest() {
                            "same content"
                        } else {
                            "different content"
                        }
                    )
                    .unwrap();
                    Some((serial, bytes))
                }
                Err(Error::NotFound) => {
                    text.push_str("Current file   absent\n");
                    None
                }
                Err(e) => return Err(e),
            };
            let token = format!("{:x}", digest.finalize());
            if fields[0] == b"preview" {
                writeln!(text,"Saved version  {} ({} bytes)\nPath           {}\n\nNo change made. Confirmation token\n{}",point,row.bytes.size(),display(path)?,token).unwrap();
                return reply(text);
            }
            if fields[3] != token.as_bytes() {
                return Err(Error::WouldBlock);
            }
            let data = row.bytes.clone();
            // Save intervening work even for a manual-only path. Refuse
            // instead of evicting any entry during a restore.
            if let Some((serial, bytes)) = current {
                if bytes.digest() == data.digest() {
                    return reply("Already current.\n".into());
                }
                // A previous attempt may have committed the displaced
                // contents before staging or publication failed.
                if let Some(saved) = h.rows.iter().rev().find(|r| {
                    r.path == path && r.label.is_empty() && r.serial == serial && r.bytes == bytes
                }) {
                    saved.bytes.verify(fs)?;
                } else {
                    if h.rows.len() >= h.count {
                        return Err(Error::NoSpace);
                    }
                    h.last = h.last.checked_add(1).ok_or(Error::NoSpace)?;
                    h.rows.push(Version {
                        point: h.last,
                        label: vec![],
                        path: path.to_vec(),
                        serial,
                        bytes,
                    });
                    persist(fs, &h)?;
                }
            }
            reclaim(fs, &h)?;
            data.stage(fs, STAGED)?;
            return Ok(Outcome::Restore(path.to_vec()));
        }
        _ => return Err(Error::Invalid),
    }
    let prepared = prepare(fs, &h)?;
    if text.is_empty() {
        text.push_str("History updated.\n")
    }
    Ok(Outcome::Publish(prepared, text.into_bytes()))
}

// Only committed references survive a restart. Run before staging the next
// mutation while the dispatcher holds exclusive access to this filesystem.
fn reclaim<D: Device>(fs: &mut Fs<D>, old: &History) -> Result<(), Error> {
    fs.sync()?;
    let live: Vec<_> = old
        .rows
        .iter()
        .filter(|r| matches!(r.bytes, Data::External(..)))
        .map(|r| r.bytes.name())
        .collect();
    for (name, attr) in fs.read_dir(DIR)? {
        if attr.kind != Kind::File {
            continue;
        }
        let path = [DIR, b"/", &name[..]].concat();
        if [UPLOAD, STAGED, NEXT].contains(&path.as_slice())
            || name.strip_prefix(b".absd-replace-").is_some_and(|v| {
                v.len() == 4 && v.iter().all(u8::is_ascii_digit) && v < b"0064".as_slice()
            })
        {
            fs.unlink(&path)?;
            continue;
        }
        let Some(suffix) = name.strip_prefix(b"data-") else {
            continue;
        };
        if suffix.len() != 64 || !suffix.iter().all(u8::is_ascii_hexdigit) {
            continue;
        }

        if !live.iter().any(|p| p.as_bytes() == path) {
            fs.unlink(&path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_large<D: Device>(fs: &mut Fs<D>) {
    fs.mkdir(b"/var").unwrap();
    fs.mkdir(HOME).unwrap();
    provision(fs).unwrap();
    let path = b"/home/operator/Documents/raw";
    let bytes: Vec<_> = (0..(512 * 1024 + 3)).map(|i| i as u8).collect();
    fs.replace_file(path, &bytes).unwrap();
    let mut h = load(fs).unwrap().unwrap();
    let (serial, data) = snapshot(fs, path, h.limit, h.limit).unwrap();
    h.append(b"", vec![(path.to_vec(), serial, data.clone())])
        .unwrap();
    let _unpublished = prepare(fs, &h).unwrap();
    let old = load(fs).unwrap().unwrap();
    assert!(old.rows.is_empty());
    reclaim(fs, &old).unwrap();
    assert!(matches!(
        fs.stat(data.name().as_bytes()),
        Err(Error::NotFound)
    ));
    capture(fs, path).unwrap();
    let saved = load(fs).unwrap().unwrap();
    assert_eq!(saved, h);
    let mut shown = Vec::new();
    loop {
        let req = format!(
            "page\x001\x00/home/operator/Documents/raw\x00{}",
            shown.len()
        );
        let Outcome::Reply(page) = request(fs, req.as_bytes()).unwrap() else {
            panic!()
        };
        shown.extend_from_slice(&page[1..]);
        if page[0] == 0 {
            break;
        }
    }
    assert_eq!(shown, bytes);
    assert!(saved.encode().len() < 1024);

    let corrupted = vec![0; bytes.len()];
    let Outcome::Reply(expected) = request(fs, b"digest\x001\x00/home/operator/Documents/raw").unwrap() else {
        panic!()
    };
    assert_eq!(expected, data.digest());
    fs.replace_file(data.name().as_bytes(), &corrupted).unwrap();
    let nonzero = format!("page\x001\x00/home/operator/Documents/raw\x00{PIECE}");
    let Outcome::Reply(page) = request(fs, nonzero.as_bytes()).unwrap() else {
        panic!()
    };
    assert_eq!(page[0], 1);
    assert_eq!(page[1..], corrupted[PIECE..2 * PIECE]);
    assert_ne!(Sha256::digest(&corrupted).as_slice(), expected.as_slice());
    fs.replace_file(data.name().as_bytes(), &bytes).unwrap();
    let first = request(fs, b"page\x001\x00/home/operator/Documents/raw\x000").unwrap();
    assert!(matches!(first, Outcome::Reply(_)));
    fs.replace_file(data.name().as_bytes(), &corrupted).unwrap();
    let Outcome::Reply(page) = request(fs, nonzero.as_bytes()).unwrap() else {
        panic!()
    };
    assert_eq!(page[0], 1);
    assert_eq!(page[1..], corrupted[PIECE..2 * PIECE]);
    assert_ne!(Sha256::digest(&corrupted).as_slice(), expected.as_slice());
    fs.replace_file(data.name().as_bytes(), &bytes).unwrap();
    let current = load(fs).unwrap().unwrap();
    assert_eq!(current.used(), current.encode().len() + bytes.len());

    reclaim(fs, &saved).unwrap();
    data.stage(fs, STAGED).unwrap();
    assert_eq!(read(fs, STAGED, BUDGET).unwrap().1, bytes);
    fs.replace_file(data.name().as_bytes(), b"broken").unwrap();
    assert_eq!(data.verify(fs), Err(BAD));
    assert_eq!(data.stage(fs, STAGED), Err(BAD));
    assert_eq!(capture(fs, path), Err(BAD));
    assert_eq!(read(fs, path, BUDGET).unwrap().1, bytes);
    fs.unlink(data.name().as_bytes()).unwrap();
    assert_eq!(capture(fs, path), Err(BAD));
    let repair = b"repair\x001\x00/home/operator/Documents/raw";
    let mut wrong = bytes.clone();
    wrong[0] ^= 1;
    fs.replace_file(path, &wrong).unwrap();
    assert!(matches!(request(fs, repair), Err(Error::WouldBlock)));
    assert_eq!(data.verify(fs), Err(BAD));
    fs.replace_file(path, &bytes).unwrap();
    let Outcome::Repair(target) = request(fs, repair).unwrap() else {
        panic!()
    };
    assert_eq!(target, data.name().as_bytes());
    assert_eq!(data.verify(fs), Err(BAD));
    fs.rename(STAGED, &target, false).unwrap();
    data.verify(fs).unwrap();
    capture(fs, path).unwrap();
    for name in [
        UPLOAD,
        NEXT,
        STAGED,
        b"/var/personal-history/.absd-replace-0002",
    ] {
        fs.replace_file(name, b"partial").unwrap();
    }
    request(fs, b"reclaim").unwrap();
    for name in [
        UPLOAD,
        NEXT,
        STAGED,
        b"/var/personal-history/.absd-replace-0002",
    ] {
        assert!(matches!(fs.stat(name), Err(Error::NotFound)));
    }
    data.verify(fs).unwrap();
    fs.unlink(&target).unwrap();
    let other = b"/home/operator/Documents/independent";
    fs.replace_file(other, b"unrelated work").unwrap();
    capture(fs, other).unwrap();
    let rows = load(fs).unwrap().unwrap().rows;
    assert_eq!(rows.len(), 3);
    // Two different objects supplied identical bytes at the same path.
    assert_ne!(rows[0].serial, rows[1].serial);
    assert_eq!(rows[0].bytes, rows[1].bytes);
    assert_eq!(rows[2].path, other);
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &[u8] = b"/home/operator/Documents/a";
    const B: &[u8] = b"/home/operator/Documents/b";
    fn item(path: &[u8], value: u8) -> (Vec<u8>, u64, Data) {
        (path.to_vec(), 1, Data::Inline(vec![value; 100]))
    }
    #[test]
    fn scope() {
        let mut h = History::new(7);
        assert!(h.automatic(A));
        for name in [
            "Documents2/a",
            "Documents/../a",
            "Documents/.profile",
            "Documents/sub/.ssh/a",
            "Documents/Id_ED25519",
            "Documents/CACHE/a",
            "Documents/secret.pem",
            "Documents/.config/startup",
            "Documents/credentials/a",
            "projects/a",
        ] {
            assert!(
                !h.automatic(alloc::format!("/home/operator/{name}").as_bytes()),
                "{name}"
            );
        }
        h.roots.push(b"/home/operator/projects".to_vec());
        assert!(h.automatic(b"/home/operator/projects/a"));
        assert!(!h.automatic(b"/home/other/Documents/a"));
    }
    #[test]
    fn bounds_and_pins() {
        let mut h = History::new(7);
        h.count = 3;
        h.append(b"point", vec![item(A, 1), item(B, 2)]).unwrap();
        h.append(b"", vec![item(A, 3)]).unwrap();
        h.append(b"", vec![item(A, 3)]).unwrap();
        assert_eq!(h.last, 2);
        h.append(b"", vec![item(A, 4)]).unwrap();
        assert_eq!(
            h.rows.iter().map(|r| r.point).collect::<Vec<_>>(),
            [1, 1, 3]
        );
        let stored = h.encode();
        assert_eq!(History::decode(&stored, 7).unwrap(), h);
        assert_eq!(h.append(b"point", vec![item(A, 7)]), Err(Error::Exists));
        h.limit = 1024;
        assert_eq!(
            h.append(b"", vec![(A.to_vec(), 1, Data::Inline(vec![0; 1024]))]),
            Err(Error::NoSpace)
        );
        assert_eq!(
            History::decode(&stored, 7).unwrap().rows[2].bytes,
            Data::Inline(vec![4; 100])
        );
    }
    #[test]
    fn shared_external_objects_are_charged_once() {
        let mut h = History::new(7);
        h.append(b"one", vec![(A.to_vec(), 1, Data::External(100, [9; 32]))]).unwrap();
        h.append(b"two", vec![(B.to_vec(), 2, Data::External(100, [9; 32]))]).unwrap();
        assert_eq!(h.used(), h.encode().len() + 100);
        assert_eq!(
            h.append(b"bad", vec![(A.to_vec(), 3, Data::External(101, [9; 32]))]),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn reject_partial_foreign_and_unknown() {
        let mut h = History::new(7);
        h.append(b"", vec![item(A, 1)]).unwrap();
        let mut stored = h.encode();
        for end in 0..stored.len() {
            assert!(History::decode(&stored[..end], 7).is_err())
        }
        assert!(History::decode(&stored, 8).is_err());
        stored[0] ^= 1;
        let end = stored.len() - 32;
        let sum = Sha256::digest(&stored[..end]);
        stored[end..].copy_from_slice(&sum);
        assert!(History::decode(&stored, 7).is_err());
    }
}
