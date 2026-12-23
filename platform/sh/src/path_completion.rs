//! Literal completion in the shell's own filesystem view.

use super::completion::{Answer, MAX_ROWS, MAX_WORD, Matches, Query};
use std::{collections::BTreeSet, fs};

const MAX_ENTRIES: usize = 4096;
const MAX_PATH_DIRS: usize = 64;

pub fn answer(query: Query, cwd: &str, home: &str, search_path: &str) -> Answer {
    let matches = find(&query.prefix, cwd, home, search_path).unwrap_or(Matches::None);
    Answer {
        id: query.id,
        matches,
    }
}

#[derive(Default)]
struct Candidates {
    names: BTreeSet<String>,
    common: Option<String>,
    more: bool,
}

impl Candidates {
    fn add(&mut self, candidate: String) {
        if let Some(common) = &mut self.common {
            let bytes = common
                .bytes()
                .zip(candidate.bytes())
                .take_while(|(a, b)| a == b)
                .count();
            common.truncate(common.floor_char_boundary(bytes));
        } else {
            self.common = Some(candidate.clone());
        }
        if self.names.insert(candidate) && self.names.len() > MAX_ROWS {
            self.names.pop_last();
            self.more = true;
        }
    }

    fn scan(
        &mut self,
        entries: fs::ReadDir,
        name: &str,
        command: bool,
        budget: &mut usize,
    ) -> Option<()> {
        for entry in entries {
            *budget = budget.checked_sub(1)?;
            let entry = entry.ok()?;
            let Ok(mut candidate) = entry.file_name().into_string() else {
                continue;
            };
            if !candidate.starts_with(name)
                || (candidate.starts_with('.') && !name.starts_with('.'))
                || candidate.len() > 255
                || candidate.chars().any(char::is_control)
            {
                continue;
            }
            let kind = entry.file_type().ok()?;
            let directory = kind.is_dir() || (kind.is_symlink() && entry.path().is_dir());
            if command
                && (directory || !(kind.is_file() || kind.is_symlink() && entry.path().is_file()))
            {
                continue;
            }
            if directory {
                candidate.push('/');
            }
            self.add(candidate);
        }
        Some(())
    }
}

fn find(prefix: &str, cwd: &str, home: &str, search_path: &str) -> Option<Matches> {
    let (start, path, command) = argument(prefix)?;
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
    let has_slash = path.contains('/');
    let home_relative = prefix[start..].starts_with("~/");
    let mut candidates = Candidates::default();
    let mut budget = MAX_ENTRIES;
    if command && !has_slash {
        // Empty PATH components are the shell's cwd, as in command lookup.
        // A partial scan cannot establish either uniqueness or a common prefix.
        for (index, directory) in search_path.split(':').enumerate() {
            if index == MAX_PATH_DIRS {
                return None;
            }
            match fs::read_dir(super::resolve(cwd, directory)) {
                Ok(entries) => candidates.scan(entries, name, true, &mut budget)?,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound
                            | std::io::ErrorKind::NotADirectory
                            | std::io::ErrorKind::PermissionDenied
                    ) => {}
                Err(_) => return None,
            }
        }
    } else {
        let parent_path = if home_relative {
            let rest = parent.strip_prefix('~')?.trim_start_matches('/');
            super::resolve(cwd, &format!("{home}/{rest}"))
        } else if parent.is_empty() && has_slash {
            "/".into()
        } else {
            super::resolve(cwd, parent)
        };
        candidates.scan(fs::read_dir(parent_path).ok()?, name, false, &mut budget)?;
    }
    let start = u16::try_from(start).ok()?;
    let replacement = |suffix: &str| {
        let path = if has_slash {
            format!("{parent}/{suffix}")
        } else {
            suffix.into()
        };
        if home_relative {
            format!(
                "~/{}",
                quote(path.strip_prefix("~/").expect("home-relative path"))
            )
        } else {
            quote(&path)
        }
    };
    let common = candidates.common?;
    if candidates.names.len() == 1 {
        let word = replacement(&common);
        return (word.len() <= MAX_WORD).then_some(Matches::Unique { start, word });
    }
    let names: Vec<_> = candidates.names.into_iter().collect();
    let extension = (common.len() > name.len())
        .then(|| replacement(&common))
        .filter(|word| {
            word.len() + names.iter().map(|name| name.len() + 1).sum::<usize>() <= MAX_WORD
        })
        .map(|word| (start, word));
    Some(Matches::Multiple {
        names,
        more: candidates.more,
        extension,
    })
}

fn quote(path: &str) -> String {
    if path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
    {
        path.into()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

// Recognize only a literal simple command and its pathname redirections.
// A heredoc delimiter or descriptor duplication is not a pathname.
fn argument(prefix: &str) -> Option<(usize, String, bool)> {
    let mut start = 0;
    let mut command = true;
    let mut redirect = false;
    let mut quote = None;
    let mut word = String::new();
    let mut chars = prefix.char_indices().peekable();
    while let Some((at, ch)) = chars.next() {
        match (quote, ch) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => word.push(ch),
            (None, '\'' | '"') => quote = Some(ch),
            (None, ' ') => {
                if at > start {
                    if !redirect {
                        command = false;
                    }
                    redirect = false;
                }
                start = at + 1;
                word.clear();
            }
            (None, '<' | '>') => {
                if redirect && at == start {
                    return None;
                }
                let leading_descriptor = prefix[start..at].bytes().all(|b| b.is_ascii_digit());
                if at > start && !redirect && !leading_descriptor {
                    command = false;
                }
                let mut end = at + 1;
                match (ch, chars.peek().map(|&(_, next)| next)) {
                    ('<', Some('<' | '>' | '&')) | ('>', Some('&')) => return None,
                    ('>', Some('>' | '|')) => {
                        chars.next();
                        end += 1;
                    }
                    _ => {}
                }
                redirect = true;
                start = end;
                word.clear();
            }
            (None, '\\') => word.push(chars.next()?.1),
            (Some('"'), '\\') => {
                let next = chars.next()?.1;
                if !matches!(next, '$' | '`' | '"' | '\\') {
                    word.push('\\');
                }
                word.push(next);
            }
            (_, '$' | '`')
            | (None, '|' | '&' | ';' | '(' | ')' | '*' | '?' | '[' | '{' | '}' | '#') => {
                return None;
            }
            _ => word.push(ch),
        }
    }
    (!command || redirect || !word.is_empty()).then_some((start, word, command && !redirect))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r2_redirect_lookup_preserves_operators_and_bounds_the_list() {
        let root = std::env::temp_dir().join(format!("absd-sh-r2-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("Makefile"), b"").unwrap();
        for index in (0..24).rev() {
            fs::write(root.join(format!("report-{index:02}")), b"").unwrap();
        }
        let cwd = root.to_str().unwrap();
        let lookup = |prefix: &str| {
            answer(
                Query {
                    id: 1,
                    prefix: prefix.into(),
                },
                cwd,
                cwd,
                "/bin",
            )
            .matches
        };
        let redirected = lookup("echo x 2>Mak");
        let expected_names = (0..16)
            .map(|index| format!("report-{index:02}"))
            .collect::<Vec<_>>();
        let many = lookup("echo rep");
        let too_small =
            Candidates::default().scan(fs::read_dir(&root).unwrap(), "Mak", false, &mut 1);
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(
            redirected,
            Matches::Unique {
                start: 9,
                word: "Makefile".into()
            }
        );
        assert_eq!(lookup("echo <<Mak"), Matches::None);
        assert_eq!(
            many,
            Matches::Multiple {
                names: expected_names,
                more: true,
                extension: Some((5, "report-".into())),
            }
        );
        assert_eq!(
            too_small, None,
            "a partial scan cannot claim a unique match"
        );
    }

    #[test]
    fn lookup_uses_shell_working_directory_and_quotes_literal_names() {
        let root = std::env::temp_dir().join(format!("absd-sh-completion-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::create_dir(root.join("sub/dir name")).unwrap();
        fs::write(root.join("sub/hello's file"), b"untouched").unwrap();
        fs::write(root.join("sub/.hidden"), b"").unwrap();
        let cwd = root.to_str().unwrap();
        let lookup = |prefix| {
            answer(
                Query {
                    id: 42,
                    prefix: String::from(prefix),
                },
                cwd,
                cwd,
                "/bin",
            )
        };
        let unique = |word: &str| Matches::Unique {
            start: 4,
            word: word.into(),
        };
        assert_eq!(
            lookup("cat sub/hel").matches,
            unique("'sub/hello'\\''s file'")
        );
        assert_eq!(lookup("cat 'sub/dir n").matches, unique("'sub/dir name/'"));
        assert_eq!(
            lookup("cat ~/sub/dir\\ name").matches,
            unique("~/'sub/dir name/'")
        );
        let relative = answer(
            Query {
                id: 1,
                prefix: "cat ~/dir\\ n".into(),
            },
            cwd,
            "sub",
            "/bin",
        );
        assert_eq!(relative.matches, unique("~/'dir name/'"));
        assert_eq!(lookup("cat sub/hid").matches, Matches::None);
        assert_eq!(lookup("cat sub/hello's/absent").matches, Matches::None);
        assert_eq!(lookup("cat missing/sec").matches, Matches::None);
        assert_eq!(lookup("cat $(echo sub)/h").matches, Matches::None);
        assert_eq!(
            lookup("cat sub/").matches,
            Matches::Multiple {
                names: vec!["dir name/".into(), "hello's file".into()],
                more: false,
                extension: None,
            }
        );
        let wire = lookup("cat sub/hel");
        assert_eq!(Answer::decode(&wire.encode()), Some(wire));
        assert_eq!(
            fs::read(root.join("sub/hello's file")).unwrap(),
            b"untouched"
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
