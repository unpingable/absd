#![feature(restricted_std)]
//! Carries opaque files from the host into the ABSD filesystem.
//!
//! Input (stdin): `ABSDFIX1`, then per file a `u16` path length, the
//! absolute path, a `u64` byte length, the file's SHA-256, and its bytes; a
//! zero path length ends the stream. Every file is constructed in a new
//! temporary object, synced, read back and verified before atomic rename
//! on the real filesystem. A path ending in `/` with zero bytes is a
//! directory, created (with its parents) and left empty. The importer knows
//! paths and bytes only; it interprets no file format.
//!
//! Step word: 1 imports into a blank device (permitting formatting it);
//! 2 adds files to an existing filesystem. Both commit with rename-no-replace.
//! 3 copies an existing writable file's committed prefix, adds the entry's
//! bytes and replaces the final name only after prefix and suffix readback.
//! Steps 2/3 carry large fixtures across boots: each final path is a verified
//! prefix until the host checks the whole file. Replaying an uncertain step 3
//! requires host reconciliation to avoid appending twice.
//! 4 replaces a file whole with the same verified-temp construction.
//! 5 removes trees: every entry is a directory entry (`PATH/`, zero bytes),
//! and the directory at `PATH`, with everything below it, is removed in one
//! commit, so a stop at any point leaves the whole tree or none of it (the
//! host tool's release removal, `scripts/release.py remove`); `/` is
//! refused, and so is a path that is absent or not a directory.
//! 6 imports ordered whole-file batches. Its
//! ABSDBAT1 stream carries a u32 format flag and batch count, then each batch's u32 entry
//! count and entries in the ABSDFIX1 entry format (without zero terminators).
//! 0 does nothing, so a durable boot can run only its reader.

use std::io::Read;

#[path = "../fixture_import_file.rs"]
mod file;
use file::Boundary;

use absd_runtime::storage;
use sha2::{Digest as _, Sha256};

const CHUNK: usize = file::CHUNK;

fn exact(input: &mut impl Read, buffer: &mut [u8]) -> Result<(), String> {
    input
        .read_exact(buffer)
        .map_err(|_| "truncated fixture stream".to_owned())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Streams each file straight to the filesystem in bounded chunks.
fn import(step: u64) -> Result<usize, String> {
    let mut input = std::io::stdin().lock();
    let mut magic = [0u8; 8];
    exact(&mut input, &mut magic)?;
    let batch = step == 6;
    if &magic != if batch { b"ABSDBAT1" } else { b"ABSDFIX1" } {
        return Err("not a fixture stream".to_owned());
    }
    let format = if batch {
        match count(&mut input)? {
            0 => false,
            1 => true,
            _ => return Err("invalid batch format flag".to_owned()),
        }
    } else {
        step == 1
    };
    let mounted = storage::mount(format, true).map_err(|e| format!("{e:?}"))?;
    if !format && mounted.formatted {
        return Err("step 2 needs a filesystem already on the device".to_owned());
    }
    println!(
        "FS MOUNT OK formatted={} seq={}",
        mounted.formatted, mounted.sequence
    );
    let mut chunk = vec![0u8; CHUNK];
    let mut files = 0;
    if batch {
        let batches = count(&mut input)?;
        for index in 1..=batches {
            let entries = count(&mut input)?;
            if entries == 0 {
                return Err("empty fixture batch".to_owned());
            }
            let mut identity = Sha256::new();
            for entry in 1..=entries {
                let length = path_length(&mut input)?;
                if length == 0 {
                    return Err("empty batch entry path".to_owned());
                }
                import_entry(
                    &mut input,
                    2,
                    entry,
                    length,
                    &mut chunk,
                    Some(&mut identity),
                )?;
            }
            storage::with_fs(|fs| fs.sync())
                .ok_or_else(|| "no filesystem mounted".to_owned())?
                .map_err(|error| format!("batch {index} sync: {error:?}"))?;
            println!(
                "FIXTURE BATCH OK index={index} files={entries} sha256={}",
                hex(&identity.finalize())
            );
            files += entries;
        }
    } else {
        loop {
            let length = path_length(&mut input)?;
            if length == 0 {
                break;
            }
            files += 1;
            import_entry(&mut input, step, files, length, &mut chunk, None)?;
        }
    }
    let mut trailing = [0u8; 1];
    if input.read(&mut trailing).map_err(|e| e.to_string())? != 0 {
        return Err("bytes after the fixture stream".to_owned());
    }
    Ok(files)
}

fn count(input: &mut impl Read) -> Result<usize, String> {
    let mut count = [0u8; 4];
    exact(input, &mut count)?;
    Ok(u32::from_le_bytes(count) as usize)
}

fn path_length(input: &mut impl Read) -> Result<usize, String> {
    let mut length = [0u8; 2];
    exact(input, &mut length)?;
    Ok(u16::from_le_bytes(length) as usize)
}

fn import_entry(
    input: &mut impl Read,
    step: u64,
    index: usize,
    length: usize,
    chunk: &mut [u8],
    identity: Option<&mut Sha256>,
) -> Result<(), String> {
    let remove = step == 5;
    let mut name = vec![0u8; length];
    exact(input, &mut name)?;
    let path = String::from_utf8(name).map_err(|e| e.to_string())?;
    if file::reserved_path(&path) && !remove {
        return Err(format!("{path}: reserved importer temporary component"));
    }
    let mut size = [0u8; 8];
    exact(input, &mut size)?;
    let mut digest = [0u8; 32];
    exact(input, &mut digest)?;
    if let Some(identity) = identity {
        identity.update((length as u16).to_le_bytes());
        identity.update(path.as_bytes());
        identity.update(size);
        identity.update(digest);
    }
    let size = u64::from_le_bytes(size);
    println!(
        "FIXTURE ENTRY index={} path_hex={} step={step}",
        index,
        hex(path.as_bytes())
    );
    if remove {
        let Some(directory) = path.strip_suffix('/') else {
            return Err(format!("{path}: step 5 removes directories only"));
        };
        if size != 0 || digest != <[u8; 32]>::from(Sha256::digest([])) {
            return Err(format!("{path}: a directory carries no bytes"));
        }
        if directory.is_empty() || !directory.starts_with('/') {
            return Err(format!("{path}: not a removable directory"));
        }
        if !std::fs::metadata(directory)
            .map_err(|e| format!("{path}: {e}"))?
            .is_dir()
        {
            return Err(format!("{path}: not a directory"));
        }
        let removed = storage::with_fs(|fs| fs.remove_tree(directory.as_bytes(), true))
            .ok_or_else(|| "no filesystem mounted".to_owned())?
            .map_err(|e| format!("{path}: {e:?}"))?;
        match std::fs::metadata(directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(format!("{path}: still present after its removal")),
        }
        println!("FIXTURE REMOVED path={directory} objects={removed}");
        return Ok(());
    }
    if let Some(directory) = path.strip_suffix('/') {
        if size != 0 || digest != <[u8; 32]>::from(Sha256::digest([])) {
            return Err(format!("{path}: a directory carries no bytes"));
        }
        std::fs::create_dir_all(directory).map_err(|e| format!("{path}: {e}"))?;
        if !std::fs::metadata(directory)
            .map_err(|e| format!("{path}: {e}"))?
            .is_dir()
        {
            return Err(format!("{path}: not a directory after creation"));
        }
        println!("FIXTURE DIRECTORY path={directory}");
        return Ok(());
    }
    if let Some(parent) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{path}: {e}"))?;
    }
    let start = storage::with_fs(|fs| {
        file::import_file(
            fs,
            input,
            step,
            &path,
            size,
            digest,
            chunk,
            |point, fs, temp| {
                if matches!(point, Boundary::DirectoryCreated | Boundary::Created) {
                    let attr = fs
                        .stat(temp.as_bytes())
                        .map_err(|error| format!("{error:?}"))?;
                    println!(
                        "FIXTURE TEMP path_hex={} final_hex={} fs_id={} serial={} kind={:?}",
                        hex(temp.as_bytes()),
                        hex(path.as_bytes()),
                        attr.fs_id,
                        attr.serial,
                        attr.kind
                    );
                }
                // Qualification build only. Cargo tracks the setting in the
                // executable's inputs; normal builds select no boundary.
                if option_env!("ABSD_FIXTURE_IMPORT_STOP") == Some(point.name()) {
                    println!("FIXTURE IMPORT STOP boundary={} final={path}", point.name());
                    std::process::exit(96);
                }
                Ok(())
            },
        )
    })
    .ok_or_else(|| "no filesystem mounted".to_owned())?
    .map_err(|error| format!("{path}: {error}"))?;
    println!(
        "FIXTURE FILE path={path} offset={start} bytes={size} sha256={}",
        hex(&digest)
    );
    Ok(())
}

fn main() {
    absd_runtime::link_anchor();
    if let Some(stop) = option_env!("ABSD_FIXTURE_IMPORT_STOP") {
        let valid = [
            Boundary::DirectoryCreated,
            Boundary::Created,
            Boundary::PrefixCopied,
            Boundary::InputWritten,
            Boundary::Synced,
            Boundary::Verified,
            Boundary::Renamed,
        ];
        if !valid.iter().any(|point| point.name() == stop) {
            println!("FIXTURE IMPORT FAILED invalid qualification stop");
            std::process::exit(95);
        }
    }
    match absd_runtime::step() {
        0 => println!("FIXTURE IMPORT SKIPPED"),
        step @ (1..=6) => match import(step) {
            Ok(files) => println!("FIXTURE IMPORT OK files={files}"),
            Err(error) => {
                println!("FIXTURE IMPORT FAILED {error}");
                std::process::exit(95);
            }
        },
        other => {
            println!("FIXTURE IMPORT FAILED unknown step {other}");
            std::process::exit(95);
        }
    }
}
