//! Offline local recovery limited to setting aside the operator login profile.
//! Never modifies account state, enrolls a user or starts a session.
use crate::{recovery::Previous, write_guard as guard};
use absd_fs::{Device, Error, Fs, Kind, OpenFlags};
pub const KEY: &[u8] = b"/var/recovery-login";
pub const PROFILE: &[u8] = b"/home/operator/.profile";
pub const SAVED: &[u8] = b"/home/operator/.profile.rescue";
pub const LEN: usize = guard::LOCAL_PENDING.len();

fn record<D: Device>(fs: &mut Fs<D>, path: &[u8]) -> Result<[u8; LEN], Error> {
    let attr = fs.stat(path)?;
    if attr.kind != Kind::File || attr.size != LEN as u64 {
        return Err(Error::Denied);
    }
    let mut bytes = [0; LEN];
    let h = fs.open(
        path,
        OpenFlags {
            read: true,
            ..Default::default()
        },
    )?;
    let n = fs.read_at(h, 0, &mut bytes);
    fs.close(h)?;
    if n? != LEN {
        return Err(Error::Denied);
    }
    Ok(bytes)
}

// Only the private console control channel after current password proof.
pub(crate) fn enroll<D: Device>(fs: &mut Fs<D>, body: &[u8]) -> Result<(), Error> {
    if body.len() < LEN {
        return Err(Error::Invalid);
    }
    let (expected, new) = body.split_at(LEN);
    if record(fs, guard::LOCAL_PATH)? != expected {
        return Err(Error::Denied);
    }
    if new.is_empty() {
        fs.unlink(KEY)?;
        fs.sync()?;
        return match fs.stat(KEY) {
            Err(Error::NotFound) => Ok(()),
            _ => Err(Error::Denied),
        };
    }
    if new == expected || guard::saved_local(new).is_none() {
        return Err(Error::Denied);
    }
    fs.replace_file(KEY, new)?;
    fs.sync()?;
    if record(fs, KEY)? != new {
        return Err(Error::Denied);
    }
    Ok(())
}

pub struct Checked {
    entry: guard::Admission,
    verifier: [u8; LEN],
    profile: absd_fs::Attr,
}
impl Checked {
    pub fn verifier(&self) -> &[u8] {
        &self.verifier
    }
    pub fn bytes(&self) -> u64 {
        self.profile.size
    }
}
pub fn inspect<D: Device>(fs: &mut Fs<D>) -> Result<Checked, &'static str> {
    let entry = guard::assess(fs, guard::Resume::Never)
        .map_err(|_| "disk not clean or outstanding recovery obligations")?;
    if entry.previous != Previous::Ended
        || crate::resume::read(fs) != Ok(Some(crate::resume::Slot::None))
    {
        return Err("unresolved disk state");
    }
    let verifier = record(fs, KEY).map_err(|_| "recovery password not enrolled or unreadable")?;
    if guard::saved_local(&verifier).is_none() {
        return Err("invalid recovery record");
    }
    let profile = fs
        .stat(PROFILE)
        .map_err(|_| "no operator profile to set aside")?;
    if profile.kind != Kind::File || profile.readonly || fs.stat(SAVED) != Err(Error::NotFound) {
        return Err("profile unavailable or .profile.rescue already exists");
    }
    Ok(Checked {
        entry,
        verifier,
        profile,
    })
}
/// Called only after the local operator authenticates against this check.
pub fn set_aside<D: Device>(fs: &mut Fs<D>, checked: Checked) -> Result<(), &'static str> {
    let current = inspect(fs)?;
    if current.entry != checked.entry
        || current.verifier != checked.verifier
        || current.profile != checked.profile
    {
        return Err("installation changed");
    }
    guard::begin(fs, checked.entry).map_err(|_| "writable entry refused")?;
    fs.rename(PROFILE, SAVED, true)
        .map_err(|_| "rename failed; check storage")?;
    fs.sync().map_err(|_| "sync failed; check storage")?;
    if fs.stat(SAVED) != Ok(checked.profile) || fs.stat(PROFILE) != Err(Error::NotFound) {
        return Err("could not confirm rename");
    }
    guard::finish_update(fs, checked.entry).map_err(|_| "could not confirm clean completion")
}
