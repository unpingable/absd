use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

struct Spool {
    file: File,
    path: PathBuf,
}

impl Spool {
    fn new(parent: &Path) -> Result<Self, String> {
        for attempt in 0..100 {
            let path = parent.join(format!(".versions-show-{}-{attempt}", std::process::id()));
            let mut options = OpenOptions::new();
            options.write(true).read(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(file) => return Ok(Self { file, path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(format!("Cannot stage history output: {error}")),
            }
        }
        Err("Cannot stage history output: too many temporary files.".into())
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn show(
    args: &mut Vec<String>,
    out: &mut impl Write,
    request: impl FnMut(&[String]) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    show_in(args, out, request, &std::env::temp_dir())
}

fn show_in(
    args: &mut Vec<String>,
    out: &mut impl Write,
    mut request: impl FnMut(&[String]) -> Result<Vec<u8>, String>,
    spool_directory: &Path,
) -> Result<(), String> {
    args[0] = "digest".into();
    let expected = request(args)?;
    if expected.len() != 32 {
        return Err("Incomplete history digest.".into());
    }
    let mut spool = Spool::new(spool_directory)?;
    args[0] = "page".into();
    let mut digest = Sha256::new();
    let mut offset = 0usize;
    loop {
        args.push(offset.to_string());
        let page = request(args)?;
        args.pop();
        let Some((&flag, chunk)) = page.split_first() else {
            return Err("Missing history response.".into());
        };
        if flag > 1 || (flag == 1 && chunk.is_empty()) {
            return Err("Incomplete history response.".into());
        }
        if chunk.len() > 32 * 1024 * 1024 - offset {
            return Err("History response is too large.".into());
        }
        spool.file.write_all(chunk).map_err(|e| e.to_string())?;
        digest.update(chunk);
        offset += chunk.len();
        if flag == 0 {
            break;
        }
    }
    if digest.finalize().as_slice() != expected.as_slice() {
        return Err("Saved history is damaged or changed.".into());
    }
    spool.file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    std::io::copy(&mut spool.file, out).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_withholds_output_when_pages_change_during_read() {
        let good: Vec<u8> = (0..70000).map(|n| n as u8).collect();
        let expected = Sha256::digest(&good);
        let mut actual = good.clone();
        let mut offsets = Vec::new();
        let mut args = vec!["show".into(), "1".into(), "file".into()];
        let mut out = Vec::new();
        let result = show(&mut args, &mut out, |args| {
            match args[0].as_str() {
                "digest" => Ok(expected.to_vec()),
                "page" => {
                    let offset = args[3].parse::<usize>().unwrap();
                    offsets.push(offset);
                    if offset == 32768 {
                        actual[40000] ^= 1;
                    }
                    let end = (offset + 32768).min(actual.len());
                    let mut page = vec![u8::from(end < actual.len())];
                    page.extend_from_slice(&actual[offset..end]);
                    Ok(page)
                }
                other => panic!("unexpected request {other}"),
            }
        });
        assert_eq!(result, Err("Saved history is damaged or changed.".into()));
        assert_eq!(offsets, [0, 32768, 65536]);
        assert!(out.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn spool_is_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("versions-show-test-{}", std::process::id()));
        if root.exists() {
            std::fs::remove_dir_all(&root).unwrap();
        }
        std::fs::create_dir(&root).unwrap();
        let good = b"saved bytes";
        let expected = Sha256::digest(good);
        let mut mode = None;
        let mut args = vec!["show".into(), "1".into(), "/unwritable-source-parent/file".into()];
        let mut out = Vec::new();
        show_in(&mut args, &mut out, |args| {
            if args[0] == "digest" {
                return Ok(expected.to_vec());
            }
            let entries: Vec<_> = std::fs::read_dir(&root).unwrap().collect();
            assert_eq!(entries.len(), 1);
            mode = Some(entries[0].as_ref().unwrap().metadata().unwrap().permissions().mode() & 0o777);
            let mut page = vec![0];
            page.extend_from_slice(good);
            Ok(page)
        }, &root).unwrap();
        assert_eq!(mode, Some(0o600));
        assert_eq!(out, good);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn show_enforces_the_existing_history_budget() {
        for size in [32 * 1024 * 1024, 32 * 1024 * 1024 + 1] {
            let bytes = vec![7; size];
            let expected = Sha256::digest(&bytes);
            let mut args = vec!["show".into(), "1".into(), "file".into()];
            let mut out = Vec::new();
            let result = show(&mut args, &mut out, |args| {
                match args[0].as_str() {
                    "digest" => Ok(expected.to_vec()),
                    "page" => {
                        let mut page = vec![0];
                        page.extend_from_slice(&bytes);
                        Ok(page)
                    }
                    other => panic!("unexpected request {other}"),
                }
            });
            if size == 32 * 1024 * 1024 {
                result.unwrap();
                assert_eq!(out, bytes);
            } else {
                assert!(result.is_err());
                assert!(out.is_empty());
            }
        }
    }

    #[test]
    fn show_verifies_the_whole_stream_before_writing() {
        let good: Vec<u8> = (0..70000).map(|n| n as u8).collect();
        let expected = Sha256::digest(&good);
        for corrupt in [false, true] {
            let mut actual = good.clone();
            if corrupt {
                actual[40000] ^= 1;
            }
            let mut args = vec!["show".into(), "1".into(), "file".into()];
            let mut out = Vec::new();
            let result = show(&mut args, &mut out, |args| {
                match args[0].as_str() {
                    "digest" => Ok(expected.to_vec()),
                    "page" => {
                        let offset = args[3].parse::<usize>().unwrap();
                        let end = (offset + 32768).min(actual.len());
                        let mut page = vec![u8::from(end < actual.len())];
                        page.extend_from_slice(&actual[offset..end]);
                        Ok(page)
                    }
                    other => panic!("unexpected request {other}"),
                }
            });
            if corrupt {
                assert!(result.is_err());
                assert!(out.is_empty());
            } else {
                result.unwrap();
                assert_eq!(out, good);
            }
        }
    }
}
