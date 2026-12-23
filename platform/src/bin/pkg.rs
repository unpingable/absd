#![cfg_attr(target_os = "absd", feature(restricted_std, absd_fs_ext))]
#![allow(unexpected_cfgs)]
#[path = "../pkg_archive.rs"]
mod package;
#[path = "../pkg_store.rs"]
mod store;
#[path = "../pkg_home.rs"]
mod home;
#[cfg(target_os = "absd")]
#[path = "../../served-core/src/control.rs"]
#[allow(dead_code)]
mod session_control;

use package::{digest, Archive, Authority, Kind};
use std::io;
use std::path::Path;
use std::process::{Child, Command};
use store::Store;

const USAGE: &str = "pkg export-home BUNDLE ITEM ... | preview-home BUNDLE | import-home BUNDLE SHA256 FILE ... | restore-package BUNDLE SHA256 NAME ARCHIVE ARCHIVE_SHA256 | inspect ARCHIVE [SHA256] | verify ARCHIVE SHA256 | install ARCHIVE SHA256 | list | info ID | status | recover | select NAME ID | rollback NAME | forget-previous NAME | deselect NAME | remove ID | run NAME [--replace-file ABSOLUTE_PATH -- | --] [ARGS...]";

fn describe(manifest: &package::Manifest, id: &str) {
    println!("{} {} {id}", manifest.name, manifest.version);
    match manifest.kind {
        Kind::Program => println!("entrypoint {} release {}", manifest.entrypoint, manifest.release),
        Kind::Data => println!("kind data release {}", manifest.release),
    }
    if let Some(binding) = &manifest.data {
        println!("data {} {} {}", binding.package, binding.path, binding.sha256);
    }
    println!("target x86_64-unknown-absd kernel-abi {} app-abi {} c-abi 2", absd_release::KERNEL_ABI, absd_release::APP_ABI);
    println!("provenance-fsd-protocol {} provenance-fs-format {}", manifest.fsd_protocol, manifest.fs_format);
    let (provider, authority) = manifest.authority.binding();
    println!("provider {provider} authority {authority}");
    println!("declared-source {}", manifest.source);
    println!("declared-receipt {}", manifest.receipt_sha256);
    println!("declared-toolchain {}", manifest.toolchain);
    println!("publisher unauthenticated");
    println!("restricted-input {}", manifest.restricted_input);
}

fn run(args: &[String]) -> io::Result<i32> {
    match args {
        [command, rest @ ..] if matches!(command.as_str(), "export-home" | "preview-home" | "import-home" | "restore-package") => home::run(command, rest).map(|()| 0),
        [command, archive_path, rest @ ..] if command == "inspect" && rest.len() <= 1 => {
            let path = Path::new(archive_path);
            let expected = match rest.first() {
                Some(pin) => pin.clone(),
                None => package::digest_file(path)?,
            };
            let archive = Archive::open(path, &expected, None)?;
            let manifest = package::Manifest::parse(&archive.manifest_bytes)?;
            describe(&manifest, &digest(&archive.manifest_bytes));
            println!("archive-sha256 {expected}");
            println!("{} files, {} bytes", archive.files().count(), archive.files().map(|(_, n)| n).sum::<u64>());
            Ok(0)
        }
        [command, archive_path, expected] if command == "verify" || command == "install" => {
            let path = Path::new(archive_path);
            let id = if command == "install" {
                Store::install_archive(path, expected)?
            } else {
                digest(&Archive::open(path, expected, None)?.manifest_bytes)
            };
            println!("{id}");
            Ok(0)
        }
        [command] if command == "list" => Store::open_read()?.list().map(|()| 0),
        [command, id] if command == "info" => {
            let manifest = Store::open_read()?.artifact(id)?;
            describe(&manifest, id);
            Ok(0)
        }
        [command] if command == "status" => Store::status().map(|()| 0),
        [command] if command == "recover" => Store::open_mut().map(|_| 0),
        [command, name, id] if command == "select" => Store::open_mut()?.select(name, id).map(|()| 0),
        [command, name] if command == "rollback" => Store::open_mut()?.rollback(name).map(|()| 0),
        [command, name] if command == "forget-previous" => Store::open_mut()?.forget_previous(name).map(|()| 0),
        [command, name] if command == "deselect" => Store::open_mut()?.deselect(name).map(|()| 0),
        [command, id] if command == "remove" => {
            Store::open_mut().map_err(|error| package::invalid(format!("reference-unknown: {error}")))?.remove(id)?;
            println!("{id}");
            Ok(0)
        }
        [command, name, rest @ ..] if command == "run" => {
            launch(name, rest)
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
}

fn launch_binding(authority: Authority, args: &[String]) -> io::Result<(Option<&str>, &[String])> {
    if authority == Authority::ReplaceFile {
        if let [option, target, separator, rest @ ..] = args
            && option == "--replace-file"
            && separator == "--"
            && target != "/"
            && absd_fsd::proto::normalize(target.as_bytes()).as_deref() == Some(target.as_bytes())
        {
            return Ok((Some(target), rest));
        }
        return Err(package::invalid("replace-file packages require --replace-file with one canonical absolute path and --"));
    }
    if args.first().is_some_and(|arg| arg == "--replace-file") {
        return Err(package::invalid("selected package does not declare replace-file authority"));
    }
    let arguments = if args.first().is_some_and(|arg| arg == "--") { &args[1..] } else { args };
    Ok((None, arguments))
}

#[cfg(target_os = "absd")]
fn replacement_stage(target: &str, run_id: &str) -> io::Result<std::path::PathBuf> {
    use absd_runtime::fsd::{self, ChildFs};

    let scratch = std::env::temp_dir();
    let scratch_name = scratch.as_os_str().as_encoded_bytes();
    let session = scratch_name.strip_prefix(b"/tmp/session-").unwrap_or_default();
    if session.is_empty() || !session.iter().all(u8::is_ascii_digit) {
        return Err(package::invalid("named-file replacement requires session-private scratch"));
    }
    let stage = scratch.join(format!("pkg-{run_id}"));
    std::fs::create_dir(&stage)?;
    fsd::set_next_child(ChildFs::Mounts(vec![
        absd_fsd::proto::Mount::replace_file(target.as_bytes()),
        absd_fsd::proto::Mount::new(stage.as_os_str().as_encoded_bytes(), true),
    ]));
    Ok(stage)
}

fn launch(name: &str, arguments: &[String]) -> io::Result<i32> {
    let (mut child, run_id, registered, stage) = {
        let store = Store::open_mut().map_err(invalid_run_store)?;
        let (artifact, manifest) = store.selected(name)?;
        if manifest.kind == Kind::Data {
            return Err(package::invalid("data package is not executable"));
        }
        if manifest.authority == Authority::Graphical {
            return Err(package::invalid(format!(
                "{name}: graphical foreground authority requires a managed local shell"
            )));
        }
        let (target, arguments) = launch_binding(manifest.authority, arguments)?;
        if let Some(target) = target {
            if Path::new(target).starts_with(&store.root) {
                return Err(package::invalid("package store entries cannot be replacement targets"));
            }
            #[cfg(target_os = "absd")]
            let accounted = absd_runtime::process::account_mode()
                .map_err(|code| package::invalid(format!("spawn account observation: {code}")))?;
            #[cfg(not(target_os = "absd"))]
            let accounted = false;
            if !accounted {
                return Err(package::invalid("replace-file packages require an accounted native launch"));
            }
            if !std::fs::metadata(target)?.is_file() {
                return Err(package::invalid("replacement target must be an existing file"));
            }
        }
        #[cfg(target_os = "absd")]
        set_package_spawn_policy()
            .map_err(|code| package::invalid(format!("spawn account observation: {code}")))?;
        let run_id = store.start_run(&artifact)
            .map_err(|error| package::invalid(format!("create starting run record: {error}")))?;
        #[cfg(target_os = "absd")]
        let program = store.artifacts.join(&artifact).join(&manifest.entrypoint);
        #[cfg(not(target_os = "absd"))]
        let Some(program) = std::env::var_os("ABSD_PKG_TEST_RUNNER").map(std::path::PathBuf::from) else {
            store.finish_run(&run_id)?;
            return Err(package::invalid("host run tests require ABSD_PKG_TEST_RUNNER"));
        };
        #[cfg(target_os = "absd")]
        let stage = match target {
            Some(target) => match replacement_stage(target, &run_id) {
                Ok(stage) => Some(stage),
                Err(error) => {
                    store.finish_run(&run_id)?;
                    return Err(error);
                }
            },
            None => {
                absd_runtime::fsd::set_next_child(absd_runtime::fsd::ChildFs::None);
                None
            }
        };
        #[cfg(not(target_os = "absd"))]
        let stage: Option<std::path::PathBuf> = None;
        let mut command = Command::new(program);
        command.args(arguments).env_remove("ABSD_PATCH_STAGE");
        if let Some(path) = &stage {
            command.env("ABSD_PATCH_STAGE", path);
        }
        #[cfg(target_os = "absd")]
        absd_runtime::process::omit_diagnostics_next_child();
        let child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                match store.finish_refused_run(&run_id) {
                    Ok(true) => remove_empty_stage(stage),
                    Ok(false) => eprintln!("pkg: possible published child; pending-start reference retained"),
                    Err(cleanup) => eprintln!("pkg: refused launch reference retained: {cleanup}"),
                }
                return Err(package::invalid(format!(
                    "spawn selected package child: {error} kind={:?} raw={:?}",
                    error.kind(), error.raw_os_error()
                )));
            }
        };
        let pid = child.id() as u64;
        let registered = match store.register_run(&run_id, pid) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
            result => result,
        };
        (child, run_id, registered, stage)
    };
    let result = match registered {
        Ok(_) => {
            // A fast child may already be gone from the census. Keep its
            // starting record through wait and report actual cleanup below.
            let code = wait_child(&mut child)?;
            eprintln!("pkg: child exit {code}");
            Ok(code)
        }
        Err(error) => {
            let _ = child.kill();
            child.wait().map_err(|wait_error| package::invalid(format!(
                "register package child incarnation: {error} (waiting for the child failed: {wait_error})"
            )))?;
            Err(package::invalid(format!("register package child incarnation: {error}")))
        }
    };
    remove_empty_stage(stage);
    match Store::open_mut().and_then(|store| store.finish_run(&run_id)) {
        Ok(true) => {}
        Ok(false) => eprintln!("pkg: pending-start run reference retained after child exit"),
        Err(error) => eprintln!("pkg: run reference cleanup failed: {error}"),
    }
    result
}

fn remove_empty_stage(stage: Option<std::path::PathBuf>) {
    if let Some(stage) = stage {
        // The owning SSH session sweeps remaining private scratch. Remove
        // an empty invocation directory once no child can use it.
        match std::fs::remove_dir(stage) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => eprintln!("pkg: replacement scratch retained for session cleanup: {error}"),
        }
    }
}

#[cfg(target_os = "absd")]
fn set_package_spawn_policy() -> Result<(), i64> {
    absd_runtime::process::deny_spawn_to_children(true);
    // An account member's children inherit its account binding; the kernel
    // refuses any other binding from a member (fsd_enrollment
    // construction_account), so no parent binding is requested here. The
    // account mode is still observed, so an unobservable account refuses.
    absd_runtime::process::account_mode()?;
    Ok(())
}

#[cfg(not(target_os = "absd"))]
fn wait_child(child: &mut Child) -> io::Result<i32> {
    child.wait()?.code().ok_or_else(|| package::invalid("child exit status unavailable"))
}

#[cfg(target_os = "absd")]
fn wait_child(child: &mut Child) -> io::Result<i32> {
    let Some((events, _requests)) = absd_runtime::session::channel() else {
        return child.wait()?.code().ok_or_else(|| package::invalid("child exit status unavailable"));
    };
    let mut decoder = session_control::Decoder::new(session_control::EVENTS);
    loop {
        if let Some(status) = child.try_wait()? {
            return status.code().ok_or_else(|| package::invalid("child exit status unavailable"));
        }
        let mut bytes = [0u8; 64];
        match absd_runtime::read_within(events, &mut bytes, 4) {
            Ok(0) => return cancel_child(child, "session channel closed"),
            Ok(count) => {
                decoder.push(&bytes[..count]);
                loop {
                    let frame = decoder.next().map_err(|_| package::invalid("malformed pkg session event"))?;
                    match frame {
                        Some(session_control::Frame::Interrupt | session_control::Frame::End) => {
                            return cancel_child(child, "session ended");
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
            }
            Err(-110) => {}
            Err(code) => return cancel_child(child, &format!("session event failed ({code})")),
        }
    }
}

#[cfg(target_os = "absd")]
fn cancel_child(child: &mut Child, why: &str) -> io::Result<i32> {
    eprintln!("pkg: {why}; ending package child");
    child.kill()?;
    let _ = child.wait()?;
    Ok(130)
}

fn invalid_run_store(error: io::Error) -> io::Error {
    if matches!(error.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem) {
        package::invalid(format!("cannot record a run reference; retry with a writable operator store: {error}"))
    } else {
        package::invalid(format!("cannot record a run reference: {error}"))
    }
}

fn main() {
    #[cfg(target_os = "absd")]
    absd_runtime::link_anchor();
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args == ["--help"] {
        println!("{USAGE}");
        return;
    }
    match run(&args) {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            if let Some(code) = error.raw_os_error() {
                eprintln!("pkg: {error} (fsd-status {code})");
            } else {
                eprintln!("pkg: {error}");
            }
            std::process::exit(if error.kind() == io::ErrorKind::InvalidInput { 2 } else { 1 });
        }
    }
}

#[cfg(test)]
mod launch_binding_tests {
    use super::*;

    #[test]
    fn replacement_requires_matching_manifest_and_one_canonical_absolute_name() {
        assert_eq!(launch_binding(package::Authority::StdioOnly, &["--replace-file".into(), "/home/operator/a".into(), "--".into()]).unwrap_err().kind(), io::ErrorKind::InvalidData);
        let arguments = ["--replace-file".into(), "/home/operator/a".into(), "--".into(), "a".into()];
        let (target, child) = launch_binding(package::Authority::ReplaceFile, &arguments).unwrap();
        assert_eq!(target, Some("/home/operator/a"));
        assert_eq!(child, ["a"]);
        for target in ["/", "a", "/home/operator/../b", "/home/operator/a/", "/home/operator//b"] {
            let arguments = ["--replace-file".into(), target.into(), "--".into()];
            assert!(launch_binding(package::Authority::ReplaceFile, &arguments).is_err());
        }
        assert!(launch_binding(package::Authority::ReplaceFile, &[]).is_err());
        let ordinary = ["--".into(), "--replace-file".into()];
        assert_eq!(launch_binding(package::Authority::StdioOnly, &ordinary).unwrap(), (None, &ordinary[1..]));
    }
}
