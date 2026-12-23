#![cfg_attr(not(target_os = "linux"), feature(restricted_std))]
//! Inspect an installed file and browse its optional, digest-bound source set.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const USAGE: &str =
    "usage: source-set BINDING ARTIFACT [--media ROOT] info|verify|list|show MEMBER|copy DEST";
const MAX_MANIFEST: usize = 512 * 1024;
const MAX_MEMBER: usize = 8 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    schema: String,
    release: String,
    revision: String,
    release_set_sha256: String,
    stock_plan_sha256: String,
    artifact_path: String,
    artifact_sha256: String,
    manifest_sha256: String,
}

#[derive(Deserialize)]
struct Manifest {
    schema: String,
    set: String,
    release: String,
    revision: String,
    release_set_sha256: String,
    build_closure: String,
    members: Vec<Member>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    path: String,
    bytes: usize,
    sha256: String,
}

fn refuse(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn segment(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.+-".contains(&byte))
}

fn regular(path: &Path) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(refuse(format!(
            "expected regular file at {}",
            path.display()
        )));
    }
    File::open(path)
}

fn directory(path: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(refuse(format!("expected directory at {}", path.display())));
    }
    Ok(())
}

fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    regular(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(refuse("file exceeds declared size or format limit"));
    }
    Ok(bytes)
}

impl Binding {
    fn read(path: &Path) -> io::Result<Self> {
        let bytes = read_bounded(path, 8192)?;
        let binding: Self = serde_json::from_slice(&bytes)?;
        if binding.schema != "absd-source-binding/1"
            || !segment(&binding.release)
            || !hex(&binding.revision, 40)
            || !binding
                .artifact_path
                .strip_prefix("/bin/")
                .is_some_and(segment)
            || ![
                &binding.release_set_sha256,
                &binding.stock_plan_sha256,
                &binding.artifact_sha256,
                &binding.manifest_sha256,
            ]
            .into_iter()
            .all(|value| hex(value, 64))
        {
            return Err(refuse("invalid binding identity"));
        }
        Ok(binding)
    }

    fn check_artifact(&self, path: &Path) -> io::Result<()> {
        let mut hash = Sha256::new();
        io::copy(&mut regular(path)?, &mut hash)?;
        if format!("{:x}", hash.finalize()) != self.artifact_sha256 {
            return Err(refuse(format!(
                "artifact digest mismatch at {}",
                path.display()
            )));
        }
        Ok(())
    }

    fn components(&self) -> [&str; 4] {
        [
            "src",
            "releases",
            &self.release_set_sha256,
            &self.manifest_sha256,
        ]
    }

    fn open_set(&self, media: &Path) -> io::Result<(PathBuf, Vec<u8>, Manifest)> {
        let mut root = media.to_owned();
        directory(&root)?;
        for component in self.components() {
            root.push(component);
            directory(&root)?;
        }
        let raw = read_bounded(&root.join("MANIFEST"), MAX_MANIFEST)?;
        if format!("{:x}", Sha256::digest(&raw)) != self.manifest_sha256 {
            return Err(refuse("manifest digest mismatch"));
        }
        let manifest: Manifest = serde_json::from_slice(&raw)?;
        if manifest.schema != "absd-source-set/1"
            || manifest.set != "src-base"
            || manifest.release != self.release
            || manifest.revision != self.revision
            || manifest.release_set_sha256 != self.release_set_sha256
            || manifest.build_closure != "partial"
            || manifest.members.is_empty()
        {
            return Err(refuse("manifest identity mismatch or empty source set"));
        }
        let mut previous = "";
        for member in &manifest.members {
            if !member.path.starts_with("platform/") || !member.path.split('/').all(segment) {
                return Err(refuse(format!("unsafe member path: {:?}", member.path)));
            }
            if member.path.as_str() <= previous
                || member.bytes > MAX_MEMBER
                || !hex(&member.sha256, 64)
            {
                return Err(refuse(format!(
                    "invalid, duplicate or unordered member: {}",
                    member.path
                )));
            }
            previous = &member.path;
        }
        Ok((root, raw, manifest))
    }
}

impl Member {
    fn read_checked(&self, root: &Path) -> io::Result<Vec<u8>> {
        let read = || {
            let mut parts = self.path.rsplitn(2, '/');
            let name = parts.next().unwrap();
            let mut parent = root.to_owned();
            for segment in parts.next().unwrap().split('/') {
                parent.push(segment);
                directory(&parent)?;
            }
            read_bounded(&parent.join(name), self.bytes)
        };
        let bytes = read().map_err(|error| refuse(format!("member {}: {error}", self.path)))?;
        if bytes.len() != self.bytes || format!("{:x}", Sha256::digest(&bytes)) != self.sha256 {
            return Err(refuse(format!("member digest mismatch: {}", self.path)));
        }
        Ok(bytes)
    }
}

fn copy_set(
    binding: &Binding,
    members: &[Member],
    root: &Path,
    destination: &Path,
) -> io::Result<()> {
    let name = destination
        .file_name()
        .ok_or_else(|| refuse("destination needs a fresh directory name"))?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if fs::canonicalize(parent)?
        .join(name)
        .starts_with(fs::canonicalize(root)?)
    {
        return Err(refuse("destination is inside the source set"));
    }
    fs::create_dir(destination).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            refuse(format!(
                "destination already exists: {}",
                destination.display()
            ))
        } else {
            error
        }
    })?;
    let write = || {
        for member in members {
            let bytes = member.read_checked(root)?;
            let path = destination.join(&member.path);
            fs::create_dir_all(path.parent().unwrap())?;
            File::create_new(path)?.write_all(&bytes)?;
        }
        let marker = serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "absd-source-derivation/1",
            "state": "derived",
            "parent": binding,
        }))?;
        File::create_new(destination.join("DERIVED.json"))?.write_all(&marker)?;
        Ok(())
    };
    let result = write();
    if result.is_err() {
        // Only the fresh workspace is ours to discard. A killed process can
        // leave an incomplete workspace, which requires a fresh retry path.
        if let Err(error) = fs::remove_dir_all(destination) {
            eprintln!(
                "source-set: incomplete destination at {}: {error}",
                destination.display()
            );
        }
    }
    result
}

fn run(args: &[String], mut out: impl Write) -> io::Result<()> {
    let [binding_path, artifact_path, rest @ ..] = args else {
        return Err(refuse(USAGE));
    };
    let (media, action) = match rest {
        [flag, root, action @ ..] if flag == "--media" => (Path::new(root), action),
        _ => (Path::new("/"), rest),
    };
    match action {
        [name] if matches!(name.as_str(), "info" | "verify" | "list") => {}
        [name, _] if matches!(name.as_str(), "show" | "copy") => {}
        _ => return Err(refuse(USAGE)),
    }

    let binding = Binding::read(Path::new(binding_path))
        .map_err(|error| refuse(format!("binding {binding_path}: {error}")))?;
    binding.check_artifact(Path::new(artifact_path))?;
    if action[0] == "info" {
        let source_path = media.join(binding.components().join("/"));
        serde_json::to_writer_pretty(
            &mut out,
            &serde_json::json!({
                "scope": "installed-file",
                "correspondence": "declared",
                "observed_path": artifact_path,
                "binding": binding,
                "source_path": source_path,
            }),
        )?;
        writeln!(out)?;
        return Ok(());
    }

    let (root, raw, manifest) = binding
        .open_set(media)
        .map_err(|error| refuse(format!("source media {}: {error}", media.display())))?;
    let mut selected = None;
    for member in &manifest.members {
        let bytes = member.read_checked(&root)?;
        if action[0] == "show" && member.path == action[1] {
            selected = Some(bytes);
        }
    }
    match action {
        [name] if name == "list" => {
            writeln!(out, "MANIFEST")?;
            for member in manifest.members {
                writeln!(out, "{}", member.path)?;
            }
        }
        [name, member] if name == "show" => {
            if member == "MANIFEST" {
                out.write_all(&raw)?;
            } else {
                out.write_all(
                    &selected.ok_or_else(|| refuse("member is not in this source set"))?,
                )?;
            }
        }
        [name, destination] if name == "copy" => {
            copy_set(&binding, &manifest.members, &root, Path::new(destination))?;
            writeln!(out, "DERIVED {destination}")?;
        }
        _ => writeln!(
            out,
            "VERIFIED {} build-closure=partial",
            binding.manifest_sha256
        )?,
    }
    Ok(())
}

fn main() {
    #[cfg(not(target_os = "linux"))]
    absd_runtime::link_anchor();
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<_, _>>()
        .unwrap_or_default();
    let mut output = io::stdout().lock();
    if let Err(error) = run(&args, &mut output).and_then(|()| output.flush()) {
        eprintln!("source-set: REFUSED: {error}");
        std::process::exit(1);
    }
}
