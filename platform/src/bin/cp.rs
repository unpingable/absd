#![cfg_attr(target_os = "absd", feature(restricted_std, absd_fs_ext))]
//! `cp [-r] SOURCE DEST` or `cp [-r] SOURCE... DIRECTORY`: copies each
//! file's bytes (with `-r`, a directory and everything below it) through
//! this process's own filesystem view, so it writes only where that view
//! is writable. Nothing but bytes is copied: ABSD files carry no owner,
//! mode, or times, and the read-only flag is not carried over. An object
//! that cannot be copied is reported, the rest of a tree is still copied,
//! and the exit status is 1. Each file is copied into a fresh sibling,
//! synced, then published by replacing rename. Existing readers retain the
//! old file. Copying a tree is not atomic. A failure may leave a private
//! temporary; an uncertain rename is reported, never retried as success.

#[path = "../cmd_flags.rs"]
mod cmd_flags;
#[path = "../file_replace.rs"]
mod file_replace;

use std::io;
#[cfg(target_os = "absd")]
use std::os::absd::fs::MetadataExt;
#[cfg(not(target_os = "absd"))]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

fn same_object(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "absd")]
    {
        a.filesystem_id() == b.filesystem_id() && a.object_serial() == b.object_serial()
    }
    #[cfg(not(target_os = "absd"))]
    {
        a.dev() == b.dev() && a.ino() == b.ino()
    }
}

fn report(from: &Path, to: &Path, error: io::Error) {
    eprintln!("cp: {} -> {}: {error}", from.display(), to.display());
}

fn copy_file(from: &Path, to: &Path) -> io::Result<()> {
    let source = std::fs::metadata(from)?;
    match std::fs::metadata(to) {
        Ok(target) if same_object(&source, &target) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source and destination are the same file",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut input = std::fs::File::open(from)?;
    file_replace::replace_with(to, |output| io::copy(&mut input, output).map(|_| ()))
}

/// Copies the directory `from` and everything below it; each object that
/// cannot be copied is reported and the rest goes on. Whether all of it
/// was copied.
fn copy_tree(from: &Path, to: &Path) -> bool {
    let prepared = (|| {
        // Refuse to copy a directory into itself (the copy would never end).
        let origin = std::fs::canonicalize(from)?;
        let parent = to
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let target = std::fs::canonicalize(parent)?.join(to.file_name().unwrap_or_default());
        if target.starts_with(&origin) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot copy a directory into itself",
            ));
        }
        match std::fs::create_dir(to) {
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists
                    && std::fs::metadata(to)?.is_dir() => {}
            other => other?,
        }
        let mut names: Vec<_> = std::fs::read_dir(from)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<Result<_, _>>()?;
        names.sort();
        Ok(names)
    })();
    let names: Vec<std::ffi::OsString> = match prepared {
        Ok(names) => names,
        Err(error) => {
            report(from, to, error);
            return false;
        }
    };
    let mut all = true;
    for name in names {
        let (from, to) = (from.join(&name), to.join(&name));
        let copied = match std::fs::metadata(&from) {
            Ok(meta) if meta.is_dir() => copy_tree(&from, &to),
            Ok(_) => copy_file(&from, &to)
                .map_err(|error| report(&from, &to, error))
                .is_ok(),
            Err(error) => {
                report(&from, &to, error);
                false
            }
        };
        all &= copied;
    }
    all
}

fn main() {
    #[cfg(target_os = "absd")]
    absd_runtime::link_anchor();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let recursive = cmd_flags::take("cp", &mut args, &["-r", "-R"])
        .iter()
        .any(|flag| flag == "-r" || flag == "-R");
    if args.len() < 2 {
        eprintln!("cp: usage: cp [-R] SOURCE DEST | cp [-R] SOURCE... DIRECTORY");
        std::process::exit(2);
    }
    let dest = PathBuf::from(args.pop().unwrap());
    let into = std::fs::metadata(&dest).is_ok_and(|m| m.is_dir());
    if args.len() > 1 && !into {
        eprintln!("cp: {}: not a directory", dest.display());
        std::process::exit(1);
    }
    let mut status = 0;
    for source in &args {
        let from = Path::new(source);
        let to = match (into, from.file_name()) {
            (true, Some(name)) => dest.join(name),
            (true, None) => {
                eprintln!("cp: {source}: has no name to copy under {}", dest.display());
                status = 1;
                continue;
            }
            (false, _) => dest.clone(),
        };
        let result = match std::fs::metadata(from) {
            Ok(meta) if meta.is_dir() && !recursive => Err(io::Error::new(
                io::ErrorKind::IsADirectory,
                "is a directory (use -r)",
            )),
            Ok(meta) if meta.is_dir() => {
                if !copy_tree(from, &to) {
                    status = 1;
                }
                continue;
            }
            Ok(_) => copy_file(from, &to),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            report(from, &to, error);
            status = 1;
        }
    }
    std::process::exit(status);
}

#[cfg(all(test, not(target_os = "absd")))]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn copy_replaces_without_changing_an_existing_reader() {
        let root = std::env::temp_dir().join(format!(
            "absd-cp-replace-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let from = root.join("source");
        let to = root.join("destination");
        std::fs::write(&from, b"new bytes").unwrap();
        std::fs::write(&to, b"old bytes").unwrap();
        let mut reader = std::fs::File::open(&to).unwrap();
        copy_file(&from, &to).unwrap();
        let mut retained = Vec::new();
        reader.read_to_end(&mut retained).unwrap();
        assert_eq!(retained, b"old bytes");
        assert_eq!(std::fs::read(&to).unwrap(), b"new bytes");
        assert!(copy_file(&from, &from).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_copy_keeps_destination_and_unrelated_temporary() {
        use std::io::Write;
        let root = std::env::temp_dir().join(format!(
            "absd-cp-failure-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let to = root.join("destination");
        std::fs::write(&to, b"old").unwrap();
        std::fs::write(root.join(".absd-replace-0000"), b"unrelated").unwrap();
        let error = file_replace::replace_with(&to, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected full device",
            ))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        assert_eq!(std::fs::read(&to).unwrap(), b"old");
        assert_eq!(
            std::fs::read(root.join(".absd-replace-0000")).unwrap(),
            b"unrelated"
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 2);
        let mut permissions = std::fs::metadata(&to).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&to, permissions).unwrap();
        assert_eq!(
            file_replace::replace_with(&to, |_| Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let missing = root.join("new");
        assert!(
            file_replace::replace_with(&missing, |_| Err(io::Error::other("injected"))).is_err()
        );
        assert!(!missing.exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
