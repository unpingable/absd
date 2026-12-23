//! The account namespace of an image without SSH, and what an image that
//! was installed with the SSH layout brings into it.
//!
//! Local login is one small verifier file. An SSH image keeps it where it
//! always was, [`LEGACY_LOCAL_LOGIN`] under `/ssh`, and its file server
//! mounts `/ssh` on the worker's control channel exactly as before: an SSH
//! release installed over an existing SSH image reads the same file, so
//! console recovery and the enrolled operator survive the upgrade with
//! nothing moved.
//!
//! A no-SSH image has no `/ssh` mount. Its worker reads [`LOCAL_LOGIN`]
//! under [`DIR`]. When a no-SSH release is installed over an image that was
//! enrolled with the SSH layout, the file server carries the enrollment
//! across in [`prepare`], before it serves anything:
//!
//! | `/accounts/local-login` | `/ssh/local-login` | result                    |
//! | ----------------------- | ------------------ | ------------------------- |
//! | a file                  | anything           | kept ([`Outcome::Kept`])  |
//! | absent                  | a valid verifier   | copied ([`Outcome::Migrated`]) |
//! | absent                  | absent             | none ([`Outcome::Unenrolled`]) |
//! | absent                  | not a verifier     | none ([`Outcome::LegacyRefused`]) |
//!
//! Precedence is therefore fixed: the accounts file always wins, and the
//! legacy file is only ever a source for a machine that has no accounts
//! file. The legacy file is never changed or removed, so going back to the
//! SSH release finds it where it left it. The copy is created under a
//! staging name and renamed, so a reset leaves either no file or the whole
//! one. Nothing else under `/ssh` is read: keys and the host key are the SSH
//! frontend's, and a no-SSH image has no use for them.
use absd_fs::{Device, Error, Fs, Kind, OpenFlags};

/// The account namespace: on the worker's control channel, never in a
/// session's mount list (`server::RESERVED`).
pub const DIR: &[u8] = b"/accounts";
/// The enrolled operator's verifier in a no-SSH image.
pub const LOCAL_LOGIN: &[u8] = b"/accounts/local-login";
const STAGING: &[u8] = b"/accounts/local-login.new";
/// Where an image installed with the SSH layout keeps the same file.
pub const LEGACY_LOCAL_LOGIN: &[u8] = b"/ssh/local-login";
/// `ABSD-LOCAL-1 operator <64 hex>\n`.
pub const VERIFIER_BYTES: usize = 87;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The accounts file exists; nothing was read from the legacy place.
    Kept,
    /// The legacy verifier was copied to the accounts file.
    Migrated,
    /// Neither file exists: the image was never enrolled.
    Unenrolled,
    /// A legacy file exists but is not a verifier; nothing was copied.
    LegacyRefused,
}

impl Outcome {
    /// The word on the file server's startup line.
    pub fn word(self) -> &'static str {
        match self {
            Self::Kept => "kept",
            Self::Migrated => "migrated",
            Self::Unenrolled => "unenrolled",
            Self::LegacyRefused => "legacy-refused",
        }
    }
}

/// Whether `bytes` is exactly one operator verifier descriptor.
pub fn is_verifier(bytes: &[u8]) -> bool {
    const HEAD: &[u8] = b"ABSD-LOCAL-1 operator ";
    bytes.len() == VERIFIER_BYTES
        && bytes.starts_with(HEAD)
        && bytes[VERIFIER_BYTES - 1] == b'\n'
        && bytes[HEAD.len()..VERIFIER_BYTES - 1]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn kind<D: Device>(fs: &mut Fs<D>, path: &[u8]) -> Result<Option<Kind>, Error> {
    match fs.stat(path) {
        Ok(attr) => Ok(Some(attr.kind)),
        Err(Error::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_small<D: Device>(fs: &mut Fs<D>, path: &[u8]) -> Result<Option<alloc::vec::Vec<u8>>, Error> {
    let attr = match fs.stat(path) {
        Ok(attr) => attr,
        Err(Error::NotFound) | Err(Error::NotDir) => return Ok(None),
        Err(error) => return Err(error),
    };
    if attr.kind != Kind::File || attr.size != VERIFIER_BYTES as u64 {
        return Ok(Some(alloc::vec::Vec::new()));
    }
    let handle = fs.open(path, OpenFlags { read: true, ..Default::default() })?;
    let mut bytes = alloc::vec![0u8; VERIFIER_BYTES];
    let mut filled = 0;
    let outcome = loop {
        if filled == bytes.len() {
            break Ok(());
        }
        match fs.read_at(handle, filled as u64, &mut bytes[filled..]) {
            Ok(0) => break Err(Error::Corrupt("local login verifier read short")),
            Ok(count) => filled += count,
            Err(error) => break Err(error),
        }
    };
    fs.close(handle)?;
    outcome.map(|()| Some(bytes))
}

/// The file server's startup preparation of a no-SSH image: [`DIR`] exists,
/// and an enrollment made under the SSH layout is carried into it (module
/// documentation). Idempotent; the caller syncs with its other startup work,
/// and a second run after a reset finds either state consistent.
pub fn prepare<D: Device>(fs: &mut Fs<D>) -> Result<Outcome, Error> {
    match kind(fs, DIR)? {
        Some(Kind::Dir) => {}
        Some(_) => return Err(Error::NotDir),
        None => fs.mkdir(DIR)?,
    }
    if kind(fs, STAGING)?.is_some() {
        fs.unlink(STAGING)?;
    }
    if kind(fs, LOCAL_LOGIN)?.is_some() {
        return Ok(Outcome::Kept);
    }
    let Some(legacy) = read_small(fs, LEGACY_LOCAL_LOGIN)? else {
        return Ok(Outcome::Unenrolled);
    };
    if !is_verifier(&legacy) {
        return Ok(Outcome::LegacyRefused);
    }
    let handle = fs.open(STAGING, OpenFlags { write: true, create: true, create_new: true, ..Default::default() })?;
    let mut written = 0;
    let outcome = loop {
        if written == legacy.len() {
            break Ok(());
        }
        match fs.write_at(handle, written as u64, &legacy[written..]) {
            Ok(0) => break Err(Error::NoSpace),
            Ok(count) => written += count,
            Err(error) => break Err(error),
        }
    };
    fs.close(handle)?;
    outcome?;
    fs.sync()?;
    fs.rename(STAGING, LOCAL_LOGIN, true)?;
    Ok(Outcome::Migrated)
}

#[cfg(test)]
mod tests {
    //! Standing upgrade coverage: every case starts from a disk laid out as
    //! an installer of some release wrote it, and asks what the next release
    //! finds. Add a layout here when an installer's site files change.
    use super::*;
    use alloc::rc::Rc;
    use alloc::vec::Vec;
    use core::cell::RefCell;
    use std::collections::BTreeMap;

    use absd_fs::SECTOR;

    #[derive(Clone)]
    struct Disk(Rc<RefCell<BTreeMap<u64, [u8; SECTOR]>>>);

    impl Device for Disk {
        fn sectors(&self) -> u64 {
            4096
        }
        fn read(&mut self, sector: u64, buffer: &mut [u8; SECTOR]) -> Result<(), Error> {
            *buffer = self.0.borrow().get(&sector).copied().unwrap_or([0; SECTOR]);
            Ok(())
        }
        fn write(&mut self, sector: u64, buffer: &[u8; SECTOR]) -> Result<(), Error> {
            self.0.borrow_mut().insert(sector, *buffer);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    const VERIFIER: &[u8; VERIFIER_BYTES] =
        b"ABSD-LOCAL-1 operator 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    const OTHER: &[u8; VERIFIER_BYTES] =
        b"ABSD-LOCAL-1 operator fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n";
    const KEYS: &[u8] = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBaseLayoutOperatorKey operator\n";

    fn put(fs: &mut Fs<Disk>, path: &[u8], data: &[u8]) {
        let handle = fs.open(path, OpenFlags { write: true, create: true, create_new: true, ..Default::default() }).unwrap();
        assert_eq!(fs.write_at(handle, 0, data).unwrap(), data.len());
        fs.close(handle).unwrap();
    }

    fn get(fs: &mut Fs<Disk>, path: &[u8]) -> Option<Vec<u8>> {
        let attr = fs.stat(path).ok()?;
        let handle = fs.open(path, OpenFlags { read: true, ..Default::default() }).unwrap();
        let mut bytes = alloc::vec![0u8; attr.size as usize];
        let mut filled = 0;
        while filled < bytes.len() {
            filled += fs.read_at(handle, filled as u64, &mut bytes[filled..]).unwrap();
        }
        fs.close(handle).unwrap();
        Some(bytes)
    }

    /// The site files an SSH installer at the base layout writes
    /// (scripts/operator_image.py at 0a9fb2c77: /etc, /ssh/authorized_keys,
    /// /ssh/local-login), plus the host key the SSH file server made.
    fn base_layout(local_login: Option<&[u8]>) -> Disk {
        let disk = Disk(Rc::new(RefCell::new(BTreeMap::new())));
        absd_fs::format(&mut disk.clone(), 7).unwrap();
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        for dir in [&b"/etc"[..], b"/ssh", b"/home", b"/home/operator"] {
            fs.mkdir(dir).unwrap();
        }
        put(&mut fs, b"/etc/network.conf", b"address 10.0.2.15\nnetmask 255.255.255.0\ngateway 10.0.2.2\n");
        put(&mut fs, b"/etc/hostname", b"absd\n");
        put(&mut fs, b"/ssh/authorized_keys", KEYS);
        put(&mut fs, b"/ssh/host_ed25519_seed", &[7u8; 32]);
        put(&mut fs, b"/home/operator/notes", b"kept\n");
        if let Some(bytes) = local_login {
            put(&mut fs, LEGACY_LOCAL_LOGIN, bytes);
        }
        fs.sync().unwrap();
        disk
    }

    fn snapshot(disk: &Disk, paths: &[&[u8]]) -> Vec<Option<Vec<u8>>> {
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        paths.iter().map(|path| get(&mut fs, path)).collect()
    }

    const BASE_FILES: [&[u8]; 6] = [
        b"/etc/network.conf",
        b"/etc/hostname",
        b"/ssh/authorized_keys",
        b"/ssh/host_ed25519_seed",
        b"/home/operator/notes",
        LEGACY_LOCAL_LOGIN,
    ];

    #[test]
    fn a_base_ssh_image_given_a_no_ssh_release_keeps_console_recovery_and_every_existing_file() {
        let disk = base_layout(Some(VERIFIER));
        let before = snapshot(&disk, &BASE_FILES);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        assert_eq!(prepare(&mut fs), Ok(Outcome::Migrated));
        fs.sync().unwrap();
        drop(fs);
        // After a reboot: the enrollment is where the no-SSH worker reads
        // it, byte for byte, and nothing the SSH image had was touched.
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        assert_eq!(get(&mut fs, LOCAL_LOGIN).as_deref(), Some(&VERIFIER[..]));
        assert!(fs.stat(STAGING).is_err());
        drop(fs);
        assert_eq!(snapshot(&disk, &BASE_FILES), before);
        // Every later boot keeps it and reads nothing from the legacy place.
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        assert_eq!(prepare(&mut fs), Ok(Outcome::Kept));
    }

    #[test]
    fn the_accounts_file_wins_over_a_different_legacy_file() {
        let disk = base_layout(Some(VERIFIER));
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        fs.mkdir(DIR).unwrap();
        put(&mut fs, LOCAL_LOGIN, OTHER);
        assert_eq!(prepare(&mut fs), Ok(Outcome::Kept));
        assert_eq!(get(&mut fs, LOCAL_LOGIN).as_deref(), Some(&OTHER[..]));
        assert_eq!(get(&mut fs, LEGACY_LOCAL_LOGIN).as_deref(), Some(&VERIFIER[..]));
    }

    #[test]
    fn an_unenrolled_base_image_stays_unenrolled_and_a_fresh_no_ssh_image_is_kept() {
        let disk = base_layout(None);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        assert_eq!(prepare(&mut fs), Ok(Outcome::Unenrolled));
        assert!(fs.stat(LOCAL_LOGIN).is_err());
        // A fresh no-SSH install: the importer wrote the accounts file and
        // there is no /ssh at all.
        let disk = Disk(Rc::new(RefCell::new(BTreeMap::new())));
        absd_fs::format(&mut disk.clone(), 7).unwrap();
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        fs.mkdir(DIR).unwrap();
        put(&mut fs, LOCAL_LOGIN, VERIFIER);
        assert_eq!(prepare(&mut fs), Ok(Outcome::Kept));
        assert!(fs.stat(b"/ssh").is_err());
        // And one that was never enrolled.
        let disk = Disk(Rc::new(RefCell::new(BTreeMap::new())));
        absd_fs::format(&mut disk.clone(), 7).unwrap();
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        assert_eq!(prepare(&mut fs), Ok(Outcome::Unenrolled));
        assert_eq!(fs.stat(DIR).unwrap().kind, Kind::Dir);
    }

    #[test]
    fn a_legacy_file_that_is_not_a_verifier_is_never_installed() {
        for bad in [
            &b""[..],
            b"ABSD-LOCAL-1 operator 0123\n",
            b"ABSD-LOCAL-1 operator 0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef\n",
            b"ABSD-LOCAL-2 operator 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            b"ABSD-LOCAL-1 operator 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n\n",
        ] {
            let disk = base_layout(Some(bad));
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            assert_eq!(prepare(&mut fs), Ok(Outcome::LegacyRefused), "{bad:?}");
            assert!(fs.stat(LOCAL_LOGIN).is_err());
        }
        assert!(is_verifier(VERIFIER));
    }

    #[test]
    fn a_reset_between_the_copy_and_the_rename_leaves_no_partial_enrollment() {
        let disk = base_layout(Some(VERIFIER));
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        fs.mkdir(DIR).unwrap();
        // What a reset mid-copy can leave: a short staging file.
        put(&mut fs, STAGING, b"ABSD-LOCAL-1 oper");
        fs.sync().unwrap();
        drop(fs);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        assert!(fs.stat(LOCAL_LOGIN).is_err());
        assert_eq!(prepare(&mut fs), Ok(Outcome::Migrated));
        assert_eq!(get(&mut fs, LOCAL_LOGIN).as_deref(), Some(&VERIFIER[..]));
        assert!(fs.stat(STAGING).is_err());
    }

    #[test]
    fn accounts_that_is_not_a_directory_refuses_instead_of_serving_without_it() {
        let disk = base_layout(Some(VERIFIER));
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        put(&mut fs, DIR, b"not a directory");
        assert_eq!(prepare(&mut fs), Err(Error::NotDir));
    }
}
