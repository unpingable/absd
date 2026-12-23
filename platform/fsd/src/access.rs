use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use crate::proto::{self, Mount};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    ReadOnly(String),
    Hide(String),
    Only(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub selections: Vec<Selection>,
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cli {
    Show(Option<String>),
    Run(Run),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    Hidden,
    TraverseOnly,
    ReadOnly,
    ReadWrite,
}

pub fn parse_cli(args: &[&str]) -> Result<Cli, String> {
    match args {
        ["show"] => Ok(Cli::Show(None)),
        ["show", path] => Ok(Cli::Show(Some(path.to_string()))),
        ["show", ..] => Err("show takes at most one path".into()),
        ["run", rest @ ..] => parse_run(rest).map(Cli::Run),
        [] => Err("a subcommand is required".into()),
        [command, ..] => Err(format!("unknown subcommand {command:?}")),
    }
}

pub fn parse_run(args: &[&str]) -> Result<Run, String> {
    let mut selections = Vec::new();
    let mut at = 0;
    while at < args.len() && args[at] != "--" {
        let selection = match args[at] {
            "--ro" => Selection::ReadOnly,
            "--hide" => Selection::Hide,
            "--only" => Selection::Only,
            "--rw" => return Err("--rw would broaden authority and is not supported".into()),
            option => return Err(format!("unknown or misplaced option {option:?}")),
        };
        at += 1;
        let Some(path) = args.get(at).filter(|path| **path != "--") else {
            return Err("a selection needs a path".into());
        };
        selections.push(selection(path.to_string()));
        at += 1;
    }
    if args.get(at) != Some(&"--") {
        return Err("run needs -- before the command".into());
    }
    at += 1;
    let Some(program) = args.get(at) else {
        return Err("run needs a command after --".into());
    };
    if program.is_empty() {
        return Err("run needs a nonempty command".into());
    }
    if selections.is_empty() {
        return Err("run needs a --ro, --hide, or --only selection".into());
    }
    if selections.len() != 1 && selections.iter().any(|s| matches!(s, Selection::Only(_))) {
        return Err("--only must be the sole selection".into());
    }
    Ok(Run {
        selections,
        program: program.to_string(),
        args: args[at + 1..].iter().map(|arg| arg.to_string()).collect(),
    })
}

pub fn program_path(program: &str) -> String {
    if program.contains('/') {
        program.into()
    } else {
        format!("/bin/{program}")
    }
}

pub fn normalize(path: &str, cwd: &str) -> Result<Vec<u8>, String> {
    if path.is_empty() || path.contains('\0') {
        return Err("path is empty or contains NUL".into());
    }
    let joined = if path.starts_with('/') {
        path.to_string()
    } else {
        if !cwd.starts_with('/') {
            return Err("working directory is not absolute".into());
        }
        format!("{cwd}/{path}")
    };
    let mut parts = Vec::new();
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    Ok(format!("/{}", parts.join("/")).into_bytes())
}

fn narrows(parent: &[Mount], child: &[Mount]) -> bool {
    let rank = |mounts: &[Mount], path: &[u8]| {
        proto::covering(mounts, path).map_or(0, |mount| if mount.writable { 2 } else { 1 })
    };
    parent
        .iter()
        .chain(child)
        .all(|mount| rank(child, &mount.path) <= rank(parent, &mount.path))
}

pub fn narrow(parent: &[Mount], selections: &[Selection], cwd: &str) -> Result<Vec<Mount>, String> {
    let mut child = parent.to_vec();
    for selection in selections {
        let (path, hide) = match selection {
            Selection::ReadOnly(path) => (normalize(path, cwd)?, false),
            Selection::Hide(path) => (normalize(path, cwd)?, true),
            Selection::Only(path) => {
                let path = normalize(path, cwd)?;
                let Some(covering) =
                    proto::covering(&child, &path).filter(|_| !crate::release::hidden(&path))
                else {
                    return Err(format!(
                        "{} is not covered by this process's mounts",
                        String::from_utf8_lossy(&path)
                    ));
                };
                child = alloc::vec![Mount::new(&path, covering.writable)];
                continue;
            }
        };
        if !proto::visible_under(&child, &path) {
            return Err(format!(
                "{} is not visible in this process's view",
                String::from_utf8_lossy(&path)
            ));
        }
        if hide {
            if path == b"/" {
                child.clear();
                continue;
            }
            let exact = child.iter().any(|mount| mount.path == path);
            let covered = child
                .iter()
                .any(|mount| mount.path != path && proto::within(&path, &mount.path));
            if !exact || covered {
                return Err(format!(
                    "cannot hide {} without changing unselected siblings; only a top-level mount region is supported",
                    String::from_utf8_lossy(&path)
                ));
            }
            child.retain(|mount| !proto::within(&mount.path, &path));
        } else {
            for mount in &mut child {
                if proto::within(&mount.path, &path) {
                    mount.writable = false;
                }
            }
            if path != b"/" && !child.iter().any(|mount| mount.path == path) {
                child.push(Mount::new(&path, false));
            }
        }
        if child.len() > proto::MAX_MOUNTS {
            return Err(format!(
                "a child view carries at most {} mounts",
                proto::MAX_MOUNTS
            ));
        }
    }
    if !narrows(parent, &child) {
        return Err("selection would expand access beyond the parent view".into());
    }
    Ok(child)
}

pub fn visibility(mounts: &[Mount], path: &[u8]) -> Visibility {
    if let Some(mount) = proto::covering(mounts, path).filter(|_| !crate::release::hidden(path)) {
        if mount.writable {
            Visibility::ReadWrite
        } else {
            Visibility::ReadOnly
        }
    } else if proto::mount_ancestor(mounts, path) {
        Visibility::TraverseOnly
    } else {
        Visibility::Hidden
    }
}

pub fn render_path(
    mounts: &[Mount],
    path: &str,
    cwd: &str,
    object_read_only: Option<bool>,
) -> Result<String, String> {
    let path = normalize(path, cwd)?;
    let visibility = visibility(mounts, &path);
    if visibility != Visibility::Hidden && object_read_only.is_none() {
        return Err("a visible path needs its object read-only observation".into());
    }
    let access = match visibility {
        Visibility::Hidden => "hidden",
        Visibility::TraverseOnly => "traverse-only",
        Visibility::ReadOnly => "read-only",
        Visibility::ReadWrite => "read-write",
    };
    let object = match object_read_only {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown (path is hidden)",
    };
    let source = if visibility == Visibility::Hidden {
        "source: FSD MOUNTS on this process's own channel; STAT was not attempted"
    } else {
        "source: FSD MOUNTS and STAT on this process's own channel"
    };
    Ok(format!(
        "path: {}\nsession-access: {access}\nobject-read-only: {object}\n{source}\nscope: this process and path only; longest normalized mount path wins\n",
        String::from_utf8_lossy(&path)
    ))
}

fn visible_ancestors(mounts: &[Mount]) -> Vec<Vec<u8>> {
    let mut ancestors = Vec::new();
    for mount in mounts {
        for (index, byte) in mount.path.iter().enumerate() {
            if *byte != b'/' {
                continue;
            }
            let prefix = if index == 0 {
                &mount.path[..1]
            } else {
                &mount.path[..index]
            };
            if proto::mount_ancestor(mounts, prefix)
                && proto::covering(mounts, prefix).is_none()
                && !ancestors.iter().any(|path| path == prefix)
            {
                ancestors.push(prefix.to_vec());
            }
        }
    }
    ancestors.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    ancestors
}

pub fn render_mounts(mounts: &[Mount]) -> String {
    let mut mounts = mounts.to_vec();
    mounts.sort_by(|a, b| {
        b.path
            .len()
            .cmp(&a.path.len())
            .then_with(|| a.path.cmp(&b.path))
    });
    let mut text = String::from(
        "source: FSD MOUNTS on this process's own channel\n\
         scope: this process only; longest normalized mount path wins\n\
         object-read-only: separate per-object flag; use access show PATH\n\
         path access (highest precedence first)\n",
    );
    for mount in &mounts {
        text.push_str(&format!(
            "{} {}\n",
            String::from_utf8_lossy(&mount.path),
            if mount.writable { "rw" } else { "ro" }
        ));
    }
    for ancestor in visible_ancestors(&mounts) {
        text.push_str(&format!(
            "visible-ancestor: {}\n",
            String::from_utf8_lossy(&ancestor)
        ));
    }
    text.push_str("hidden: paths outside listed mounts and these ancestor directories\n");
    text
}
