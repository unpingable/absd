//! Selective exchange. Data import never restores a live store or runs archive code.
use super::package::{component, digest, hex_id, invalid, read_file};
use super::store::{self, Store};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, io, path::Path};

const MAX: usize = 2304 * 1024;
const COUNT: usize = 64;
const FILE: usize = 512 * 1024;
const TOTAL: usize = 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    format: u8,
    files: Vec<Data>,
    packages: Vec<Selected>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Data {
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hex: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selected {
    name: String,
    version: String,
    artifact: String,
}

fn safe_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    component(name)
        && !matches!(
            lower.split('.').next().unwrap(),
            "credentials"
                | "password"
                | "passwords"
                | "token"
                | "tokens"
                | "secret"
                | "secrets"
                | "authorized_keys"
                | "known_hosts"
                | "id_rsa"
                | "id_ecdsa"
                | "id_ed25519"
                | "id_dsa"
                | "startup"
                | "cache"
                | "caches"
                | "private"
                | "ssh"
                | "gnupg"
                | "keystore"
        )
        && ![".key", ".pem", ".p12", ".pfx", ".kdbx", ".ppk"]
            .iter()
            .any(|s| lower.ends_with(s))
}

fn folder(path: &str) -> io::Result<&str> {
    let mut parts = path.split('/');
    if path.len() > 512
        || !matches!(parts.next(), Some("Documents" | "Settings" | "AppData"))
        || !(1..=8).contains(&parts.clone().count())
        || !parts.all(safe_name)
    {
        return Err(invalid(
            "Choose a simple path under Documents, Settings or AppData. Hidden and common credential paths are blocked.",
        ));
    }
    Ok(path.rsplit_once('/').unwrap().0)
}

fn encode(raw: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(raw.len() * 2);
    for &v in raw {
        out.push(HEX[(v >> 4) as usize] as char);
        out.push(HEX[(v & 15) as usize] as char);
    }
    out
}

impl Data {
    fn bytes(&self, version: u8) -> io::Result<Vec<u8>> {
        let data = match (version, &self.text, &self.hex) {
            (1, Some(text), None)
                if text.len() <= 16 * 1024
                    && self.path.matches('/').count() == 1
                    && (self.path.starts_with("Documents/")
                        || (self.path.starts_with("Settings/")
                            && self.path.ends_with(".prefs")))
                    && !text
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) =>
            {
                text.as_bytes().to_vec()
            }
            (2, None, Some(hex)) if hex.len() <= 2 * FILE && hex.len() % 2 == 0 => {
                let nibble = |c| match c {
                    b'0'..=b'9' => Ok(c - b'0'),
                    b'a'..=b'f' => Ok(c - b'a' + 10),
                    _ => Err(invalid("Invalid binary data.")),
                };
                hex.as_bytes()
                    .chunks_exact(2)
                    .map(|pair| Ok(nibble(pair[0])? << 4 | nibble(pair[1])?))
                    .collect::<io::Result<Vec<u8>>>()?
            }
            _ => return Err(invalid("Invalid home file format or size.")),
        };
        if [
            b"PRIVATE KEY-----".as_slice(),
            b"openssh-key-v1",
            b"PuTTY-User-Key-File-",
        ]
        .iter()
        .any(|magic| data.windows(magic.len()).any(|w| w == *magic))
        {
            return Err(invalid("Private key material excluded."));
        }
        Ok(data)
    }
}

impl Bundle {
    fn validate(&self) -> io::Result<()> {
        let limit = match self.format {
            1 => 16,
            2 => COUNT,
            _ => return Err(invalid("Unsupported home bundle version.")),
        };
        if !(1..=limit).contains(&(self.files.len() + self.packages.len())) {
            return Err(invalid("Invalid number of home bundle items."));
        }
        let mut names = BTreeSet::new();
        let mut total = 0;
        for data in &self.files {
            folder(&data.path)?;
            total += data.bytes(self.format)?.len();
            if total > TOTAL
                || !names.insert(&data.path)
                || self.files.iter().any(|f| {
                    data.path
                        .strip_prefix(&f.path)
                        .is_some_and(|tail| tail.starts_with('/'))
                })
            {
                return Err(invalid("Exceeds 1 MiB or contains conflicting file paths."));
            }
        }
        for app in &self.packages {
            if !component(&app.name)
                || !component(&app.version)
                || !hex_id(&app.artifact)
                || !names.insert(&app.name)
            {
                return Err(invalid("Invalid or duplicate package reference."));
            }
        }
        Ok(())
    }
}

fn export(home: &Path, bundle: &Path, items: &[String]) -> io::Result<()> {
    if !(1..=COUNT).contains(&items.len()) {
        return Err(invalid("Choose 1 to 64 files or pkg:NAME references."));
    }
    let mut b = Bundle {
        format: 2,
        files: vec![],
        packages: vec![],
    };
    let mut remaining = TOTAL;
    for item in items {
        if let Some(name) = item.strip_prefix("pkg:") {
            let (artifact, m) = Store::open_read()?.selected(name)?;
            b.packages.push(Selected {
                name: m.name,
                version: m.version,
                artifact,
            });
        } else {
            parents(home, item, false)?;
            let raw = read_file(&home.join(item), FILE.min(remaining))
                .map_err(|e| invalid(format!("{item}: {e} (512 KiB per file, 1 MiB total)")))?;
            remaining -= raw.len();
            b.files.push(Data {
                path: item.clone(),
                text: None,
                hex: Some(encode(&raw)),
            });
        }
    }
    b.validate()?;
    let bytes = serde_json::to_vec(&b).map_err(|_| invalid("Cannot encode the home bundle."))?;
    if bytes.len() > MAX {
        return Err(invalid("Bundle exceeds 2304 KiB. Select fewer items."));
    }
    eprintln!("Plaintext export. Check the selected files for secrets before sharing.");
    store::make_file(bundle, &bytes)?;
    println!(
        "Saved {} files and {} package references.\n  SHA256  {}",
        b.files.len(),
        b.packages.len(),
        digest(&bytes)
    );
    Ok(())
}

fn parents(home: &Path, path: &str, create: bool) -> io::Result<()> {
    let mut dir = home.to_path_buf();
    for component in folder(path)?.split('/') {
        dir.push(component);
        if create {
            store::ensure_directory(&dir)?;
        } else if store::exists(&dir)? {
            store::directory(&dir)?;
        } else {
            break;
        }
    }
    Ok(())
}

fn available(home: &Path, path: &str) -> io::Result<bool> {
    parents(home, path, false)?;
    Ok(!store::exists(&home.join(path))?)
}

fn status(app: &Selected) -> io::Result<&'static str> {
    let store = Store::open_read()?;
    if let Some((id, _)) = store.selection(&app.name)? {
        if id != app.artifact {
            return Ok("different selection");
        }
        let m = store.artifact(&id)?;
        return Ok(if m.name == app.name && m.version == app.version {
            "selected"
        } else {
            "manifest conflict"
        });
    }
    if !store::exists(&store.artifacts.join(&app.artifact))? {
        return Ok("not installed");
    }
    let m = store.artifact(&app.artifact)?;
    Ok(if m.name == app.name && m.version == app.version {
        "installed, not selected"
    } else {
        "manifest conflict"
    })
}

fn preview(home: &Path, b: &Bundle, pin: &str) {
    println!(
        "Home preview. Nothing changed.\n  SHA256  {pin}\n  Format  {}\n\nFiles",
        b.format
    );
    for f in &b.files {
        let state = match available(home, &f.path) {
            Ok(true) => "new",
            Ok(false) => "conflict",
            Err(_) => "blocked",
        };
        println!(
            "  {state:<9} {} ({} bytes)",
            f.path,
            f.hex
                .as_ref()
                .map_or_else(|| f.text.as_ref().map_or(0, String::len), |h| h.len() / 2)
        );
    }
    if !b.packages.is_empty() {
        println!("\nPackage references only");
        println!("Obtain the original local archive and trusted transfer digest.");
        println!("Inspect it with pkg inspect ARCHIVE ARCHIVE_SHA256.");
        println!(
            "To install and select, use pkg restore-package BUNDLE SHA256 NAME ARCHIVE ARCHIVE_SHA256."
        );
        for p in &b.packages {
            println!(
                "  {} {} ({})\n    {}",
                p.name,
                p.version,
                status(p).unwrap_or("cannot verify"),
                p.artifact
            );
        }
    }
}

// A pending intent binds the exact bundle and chosen paths. It grants no
// authority. Only the operator repeating the pinned command can continue.
fn import(home: &Path, b: &Bundle, pin: &str, choices: &[String]) -> io::Result<()> {
    publish_files(home, b, pin, choices, |path| {
        println!("Created {path}");
        Ok(())
    })
}

fn publish_files(
    home: &Path,
    b: &Bundle,
    pin: &str,
    choices: &[String],
    mut published: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    if choices.is_empty() {
        return Err(invalid("Name the files to import."));
    }
    let mut chosen = BTreeSet::new();
    for path in choices {
        if !chosen.insert(path) || !b.files.iter().any(|f| f.path == *path) {
            return Err(invalid(
                "Choose each file once from the preview. Packages require separate installation.",
            ));
        }
    }
    let files: Vec<_> = b
        .files
        .iter()
        .filter(|f| chosen.contains(&f.path))
        .collect();
    let mut intent = format!("home-import-1\n{pin}\n");
    for file in &files {
        intent.push_str(&file.path);
        intent.push('\n');
    }
    let dir = home.join(".home-import");
    store::ensure_directory(&dir)?;
    // The format marker and lock are the same object. Creating an
    // empty file is atomic, so even a cut before locking is restartable.
    let lock_path = dir.join("absd-home-import-v1.lock");
    if !store::exists(&lock_path)? && fs::read_dir(&dir)?.next().is_some() {
        return Err(invalid(
            "Unrecognized .home-import directory. Inspect it before continuing.",
        ));
    }
    if store::exists(&lock_path)? {
        let meta=fs::symlink_metadata(&lock_path)?;
        if !meta.is_file() || meta.len() != 0 {
            return Err(invalid("Invalid import lock."));
        }
    }
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .read(true)
        .open(lock_path)?;
    lock.try_lock()
        .map_err(|_| invalid("Cannot lock the home importer. Retry after other imports finish."))?;
    let pending = dir.join(digest(intent.as_bytes()));
    let resume = store::exists(&pending)?;
    if resume && read_file(&pending, intent.len())? != intent.as_bytes() {
        return Err(invalid(
            "Damaged pending import. Preserve the record and inspect it before proceeding.",
        ));
    }
    let mut needed = Vec::new();
    for &f in &files {
        if available(home, &f.path)? {
            needed.push(f);
        } else if !resume || read_file(&home.join(&f.path), FILE)? != f.bytes(b.format)? {
            return Err(invalid(format!(
                "{} already exists or changed. Preserve it and choose other files.",
                f.path
            )));
        }
    }
    // One reserved scratch file under the lock. A crash can leave a short
    // scratch file but never publishes it at the destination.
    let temp = dir.join("staged");
    if store::exists(&temp)? {
        if !fs::symlink_metadata(&temp)?.is_file() {
            return Err(invalid("Unexpected staging object."));
        }
        fs::remove_file(&temp)?;
    }
    if !resume {
        store::make_file(&temp, intent.as_bytes())?;
        store::publish(&temp, &pending)?;
    } else {
        println!("Resuming the verified selection.");
    }
    for f in needed {
        let raw = f.bytes(b.format)?;
        parents(home, &f.path, true)?;
        store::make_file(&temp, &raw)?;
        store::publish(&temp, &home.join(&f.path))?;
        published(&f.path)?;
    }
    for f in &files {
        parents(home, &f.path, false)?;
        if read_file(&home.join(&f.path), FILE)? != f.bytes(b.format)? {
            return Err(invalid(format!(
                "{} changed during import. Check it before retrying.",
                f.path
            )));
        }
    }
    fs::rename(pending, dir.join("last-complete"))?;
    println!("Verified {} files.", files.len());
    Ok(())
}

fn transfer(home: &Path, cmd: &str, args: &[String]) -> io::Result<()> {
    let Some((file, rest)) = args.split_first() else {
        return Err(invalid("Specify a bundle file."));
    };
    let name = file.strip_prefix("/home/operator/").unwrap_or(file);
    if !component(name) || !name.ends_with(".json") {
        return Err(invalid(
            "Choose a NAME.json file directly in /home/operator.",
        ));
    }
    let path = home.join(name);
    if cmd == "export-home" {
        return export(home, &path, rest);
    }
    let bytes = read_file(&path, MAX)?;
    let pin = digest(&bytes);
    let b: Bundle =
        serde_json::from_slice(&bytes).map_err(|_| invalid("Malformed home bundle."))?;
    let wire_len = bytes.len();
    drop(bytes);
    b.validate()?;
    if b.format == 1 && wire_len > 65536 {
        return Err(invalid("Oversized legacy bundle."));
    }
    match (cmd, rest) {
        ("preview-home", []) => {
            preview(home, &b, &pin);
            Ok(())
        }
        ("import-home", [expected, choices @ ..]) if *expected == pin => {
            import(home, &b, &pin, choices)
        }
        ("restore-package", [expected, name, archive, transfer]) if *expected == pin => {
            let app = b
                .packages
                .iter()
                .find(|p| p.name == *name)
                .ok_or_else(|| invalid("Package not listed in this bundle."))?;
            Store::restore_selection(
                Path::new(archive),
                transfer,
                name,
                &app.version,
                &app.artifact,
            )?;
            println!(
                "Selected {} {}. No program launched.",
                app.name, app.version
            );
            Ok(())
        }
        ("restore-package", _) => Err(invalid(
            "Check the bundle digest. Use pkg restore-package BUNDLE SHA256 NAME ARCHIVE ARCHIVE_SHA256.",
        )),
        ("import-home", _) => Err(invalid(
            "Missing or mismatched SHA256. Preview and verify the bundle first.",
        )),
        _ => Err(invalid("Use pkg preview-home NAME.json.")),
    }
}

pub fn run(cmd: &str, args: &[String]) -> io::Result<()> {
    transfer(&store::operator_home()?, cmd, args)
}

#[cfg(all(test, not(target_os = "absd")))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn fresh_home_selects_passive_files_and_rechecks_every_choice() {
        let root = std::env::temp_dir().join(format!("pkg-home-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let from = root.join("from");
        let to = root.join("to");
        fs::create_dir(&from).unwrap();
        fs::create_dir(&to).unwrap();
        fs::create_dir(from.join("Documents")).unwrap();
        fs::create_dir(from.join("Settings")).unwrap();
        let doc = "Documents/report";
        let prefs = "Settings/minigzip.prefs";
        fs::write(from.join(doc), b"draft").unwrap();
        fs::write(from.join(prefs), b"level=3").unwrap();
        fs::write(from.join("Documents/other"), b"excluded").unwrap();
        let file = "move.json";
        let choices = [file.into(), doc.into(), prefs.into()];
        transfer(&from, "export-home", &choices).unwrap();
        assert!(transfer(&from, "export-home", &choices).is_err());
        fs::copy(from.join(file), to.join(file)).unwrap();
        transfer(&to, "preview-home", &[file.into()]).unwrap();
        assert_eq!(fs::read_dir(&to).unwrap().count(), 1);
        let bytes = fs::read(to.join(file)).unwrap();
        let pin = digest(&bytes);
        assert!(!String::from_utf8(bytes).unwrap().contains("excluded"));
        let request = [file.into(), pin.clone(), doc.into(), prefs.into()];
        fs::create_dir(to.join("Settings")).unwrap();
        fs::write(to.join(prefs), b"mine").unwrap();
        assert!(transfer(&to, "import-home", &request).is_err());
        assert!(!to.join(doc).exists());
        assert_eq!(fs::read(to.join(prefs)).unwrap(), b"mine");
        assert!(
            transfer(
                &to,
                "import-home",
                &[file.into(), "0".repeat(64), doc.into()]
            )
            .is_err()
        );
        assert!(
            transfer(
                &to,
                "import-home",
                &[file.into(), pin.clone(), "pkg:minigzip".into()]
            )
            .is_err()
        );
        transfer(&to, "import-home", &request[..3]).unwrap();
        assert_eq!(fs::read(to.join(doc)).unwrap(), b"draft");
        assert!(transfer(&to, "import-home", &request[..3]).is_err());
        assert!(!to.join(".pkg").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reject_hidden_nested_credentials_duplicates_and_invalid_versions() {
        for name in [
            "Documents/../report",
            "Documents/.secret",
            "Documents/passwords.txt",
            "Settings/token.prefs",
            "/Documents/name",
            "Documents/Id_ED25519",
            "Settings/.prefs",
            "Documents/cert.pem",
            ".pkg/format",
            "Settings/startup.prefs",
            "Documents/abc\n",
        ] {
            assert!(folder(name).is_err());
        }
        let mut b = Bundle {
            format: 1,
            files: vec![Data {
                path: "Documents/report".into(),
                text: Some("-----BEGIN OPENSSH PRIVATE KEY-----".into()),
                hex: None,
            }],
            packages: vec![],
        };
        assert!(b.validate().is_err());
        b.files[0].text = Some("x".repeat(FILE + 1));
        assert!(b.validate().is_err());
        b.files[0].text = Some("ok".into());
        assert!(b.validate().is_ok());
        b.format = 2;
        assert!(b.validate().is_err());
        b.format = 1;
        b.files.push(Data {
            path: "Documents/report".into(),
            text: Some("second".into()),
            hex: None,
        });
        assert!(b.validate().is_err());
        b.files.clear();
        b.packages.push(Selected {
            name: "minigzip".into(),
            version: "1".into(),
            artifact: "0".repeat(64),
        });
        assert!(b.validate().is_ok());
        b.packages[0].artifact.pop();
        assert!(b.validate().is_err());
        assert!(
            serde_json::from_str::<Bundle>(
                r#"{"format":1,"files":[],"packages":[],"run":"something"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn interrupted_publication_reconciles_identical_files_and_refuses_changes() {
        let root = std::env::temp_dir().join(format!("pkg-resume-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let dir = root.join(".home-import");
        let first = "Documents/project/build/report.bin";
        let second = "AppData/notes/tables/page";
        let contents = [0, 255, 128, 10];
        let choices = vec![second.to_owned(), first.to_owned()];
        let b = Bundle {
            format: 2,
            files: vec![
                Data {
                    path: first.into(),
                    text: None,
                    hex: Some(encode(&contents)),
                },
                Data {
                    path: second.into(),
                    text: None,
                    hex: Some(encode(b"more")),
                },
            ],
            packages: vec![],
        };
        let wire = serde_json::to_vec(&b).unwrap();
        let pin = digest(&wire);
        // A generic lock in a preexisting directory does not establish
        // that this importer owns the other files.
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("lock"), b"").unwrap();
        for name in ["staged", "last-complete"] {
            fs::write(dir.join(name), b"keep me").unwrap();
        }
        assert!(import(&root, &b, &pin, &choices).is_err());
        assert!(!root.join(first).exists());
        for name in ["staged", "last-complete"] {
            assert_eq!(fs::read(dir.join(name)).unwrap(), b"keep me");
            fs::remove_file(dir.join(name)).unwrap();
        }
        fs::remove_file(dir.join("lock")).unwrap();
        let result = publish_files(&root, &b, &pin, &choices, |path| {
            assert_eq!(path, first);
            Err(io::ErrorKind::Interrupted.into())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert!(!dir.join("last-complete").exists());
        assert!(!root.join(second).exists());
        assert_eq!(fs::read(root.join(first)).unwrap(), contents);
        let receipt = format!("home-import-1\n{pin}\n{first}\n{second}\n");
        let pending = dir.join(digest(receipt.as_bytes()));
        assert_eq!(fs::read(&pending).unwrap(), receipt.as_bytes());
        fs::write(dir.join("staged"), b"mo").unwrap();
        fs::write(root.join(first), b"mine").unwrap();
        assert!(import(&root, &b, &pin, &choices).is_err());
        assert!(!root.join(second).exists());
        assert_eq!(fs::read(root.join(first)).unwrap(), b"mine");
        fs::write(root.join(first), contents).unwrap();
        assert!(import(&root, &b, &"0".repeat(64), &choices).is_err());
        fs::write(root.join("move.json"), wire).unwrap();
        transfer(
            &root,
            "import-home",
            &["move.json".into(), pin, first.into(), second.into()],
        )
        .unwrap();
        assert!(!pending.exists());
        assert_eq!(
            fs::read(dir.join("last-complete")).unwrap(),
            receipt.as_bytes()
        );
        assert_eq!(fs::read(root.join(second)).unwrap(), b"more");
        assert!(!dir.join("staged").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nested_binary_roundtrip_and_limits() {
        let root = std::env::temp_dir().join(format!("pkg-limits-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("Documents/proj")).unwrap();
        fs::create_dir_all(src.join("Settings/viewer")).unwrap();
        fs::create_dir(&dst).unwrap();
        let a = "Documents/proj/picture.bin";
        let b = "Settings/viewer/layout.dat";
        let c = "Documents/extra";
        let args = ["move.json".into(), a.into(), b.into()];
        fs::write(src.join(a), vec![255; FILE + 1]).unwrap();
        assert!(transfer(&src, "export-home", &args[..2]).is_err());
        fs::write(src.join(a), vec![255; FILE]).unwrap();
        fs::write(src.join(b), vec![0; FILE]).unwrap();
        fs::write(src.join(c), b"more").unwrap();
        assert!(
            transfer(
                &src,
                "export-home",
                &["move.json".into(), a.into(), b.into(), c.into()]
            )
            .is_err()
        );
        transfer(&src, "export-home", &args).unwrap();
        let bytes = fs::read(src.join("move.json")).unwrap();
        assert!(bytes.len() <= MAX);
        fs::write(dst.join("move.json"), &bytes).unwrap();
        transfer(
            &dst,
            "import-home",
            &["move.json".into(), digest(&bytes), a.into(), b.into()],
        )
        .unwrap();
        assert_eq!(fs::read(dst.join(a)).unwrap(), vec![255; FILE]);
        assert_eq!(fs::read(dst.join(b)).unwrap(), vec![0; FILE]);
        assert!(folder("Documents/a/b/c/d/e/f/g/h").is_ok());
        assert!(folder("Documents/a/b/c/d/e/f/g/h/i").is_err());
        assert!(folder("Documents/proj/.git/config").is_err());
        assert!(folder("AppData/app/token/value").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_reader_and_version_boundary() {
        let old =
            br#"{"format":1,"files":[{"path":"Documents/report","text":"winter"}],"packages":[]}"#;
        let mut b: Bundle = serde_json::from_slice(old).unwrap();
        b.validate().unwrap();
        assert_eq!(b.files[0].bytes(1).unwrap(), b"winter");
        b.format = 3;
        assert!(b.validate().is_err());
        b.format = 2;
        assert!(b.validate().is_err());
        b.files[0].text = None;
        b.files[0].hex = Some("0g".into());
        assert!(b.validate().is_err());
        b.files[0].hex = Some(encode(b"-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(b.validate().is_err());
        b.files[0].hex = Some(String::new());
        b.files.push(Data {
            path: "Documents/report/notes".into(),
            hex: Some(String::new()),
            text: None,
        });
        assert!(b.validate().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn linked_parent_blocks_import_and_export() {
        let root = std::env::temp_dir().join(format!("pkg-home-link-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&root, root.join("Documents")).unwrap();
        fs::write(root.join("doc"), b"elsewhere").unwrap();
        assert!(available(&root, "Documents/new").is_err());
        assert!(
            transfer(
                &root,
                "export-home",
                &["bundle.json".into(), "Documents/doc".into()]
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
}
