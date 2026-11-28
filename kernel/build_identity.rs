//! Build-time source identity. Artifact hashes remain the binary identity.
use std::path::Path;
use std::process::Command;

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()
        .map(|s| s.trim().to_owned())
}

pub fn identify(root: &Path) -> String {
    let Some(revision) = git(root, &["rev-parse", "--verify", "HEAD"]) else {
        return "revision=unknown tracked=unknown".into();
    };
    if revision.len() != 40 || !revision.bytes().all(|b| b.is_ascii_hexdigit()) {
        return "revision=unknown tracked=unknown".into();
    }
    let status = Command::new("git")
        .current_dir(root)
        .args(["diff", "--no-ext-diff", "--quiet", "HEAD", "--"])
        .status();
    let state = match status.ok().and_then(|s| s.code()) {
        Some(0) => "clean",
        Some(1) => "modified",
        _ => "unknown",
    };
    format!("revision={revision} tracked={state}")
}

pub fn emit(root: &Path) {
    println!("cargo:rerun-if-env-changed=ABSD_IGNER_IDENTITY");
    println!("cargo:rustc-check-cfg=cfg(absd_igner_identity)");
    if std::env::var("ABSD_IGNER_IDENTITY").as_deref() != Ok("1") {
        return;
    }
    println!("cargo:rustc-cfg=absd_igner_identity");
    println!("cargo:rustc-env=ABSD_KERNEL_IDENTITY={}", identify(root));
    // Track every committed input and Git state, including worktree indirection.
    // Rust also tracks newly referenced modules. This status deliberately names
    // tracked changes; it does not certify untracked files or external ELFs.
    if let Some(files) = git(root, &["ls-files", "-z"]) {
        for file in files.split('\0').filter(|f| !f.is_empty()) {
            println!("cargo:rerun-if-changed={}", root.join(file).display());
        }
    }
    for name in ["HEAD", "index", "packed-refs"] {
        if let Some(path) = git(root, &["rev-parse", "--git-path", name]) {
            println!("cargo:rerun-if-changed={}", root.join(path).display());
        }
    }
    if let Some(reference) = git(root, &["symbolic-ref", "-q", "HEAD"])
        && let Some(path) = git(root, &["rev-parse", "--git-path", &reference])
    {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    fn git(root: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git failed: {:?}", args);
        String::from_utf8(out.stdout).unwrap().trim().into()
    }
    #[test]
    fn reports_revision_and_changed_source_without_guessing() {
        let dir = std::env::temp_dir().join(format!(
            "absd-identity-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        std::fs::write(dir.join("source.rs"), "original").unwrap();
        git(&dir, &["add", "source.rs"]);
        git(
            &dir,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@invalid",
                "commit",
                "-qm",
                "fixture",
            ],
        );
        let revision = git(&dir, &["rev-parse", "HEAD"]);
        assert_eq!(identify(&dir), format!("revision={revision} tracked=clean"));
        std::fs::write(dir.join("source.rs"), "changed").unwrap();
        assert_eq!(
            identify(&dir),
            format!("revision={revision} tracked=modified")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn missing_checkout_is_explicit() {
        assert_eq!(
            identify(Path::new("/nonexistent-absd-identity")),
            "revision=unknown tracked=unknown"
        );
    }
}
