//! Import through the control channel only. Workers and sessions have no
//! mount on the private copy. Replacement is serialized by the owner loop.
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
};
const LIMIT: u64 = 8 << 20;

pub(super) fn path(program: &str) -> String {
    format!("/var/state/facts/service-{program}")
}
fn copy_hash(src: &str, mut dst: impl Write) -> io::Result<[u8; 32]> {
    let mut input = fs::File::open(src)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 32768];
    let mut total = 0;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > LIMIT {
            return Err(io::Error::other("worker too large"));
        }
        hash.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
    }
    if total == 0 {
        return Err(io::Error::other("empty worker"));
    }
    Ok(hash.finalize().into())
}

pub(super) fn current(program: &str, pin: [u8; 32]) -> bool {
    copy_hash(&path(program), io::sink()).is_ok_and(|hash| hash == pin)
}

pub(super) fn install(program: &str, pin: [u8; 32]) -> Result<(), String> {
    if current(program, pin) {
        return Ok(());
    }
    let source = format!("/home/operator/Services/bin/{program}");
    let temp = "/var/state/facts/service-new";
    let result = (|| -> io::Result<()> {
        let mut out = fs::File::create(temp)?;
        if copy_hash(&source, &mut out)? != pin {
            return Err(io::Error::other("worker digest mismatch"));
        }
        out.sync_all()?;
        drop(out);
        if copy_hash(temp, io::sink())? != pin {
            return Err(io::Error::other("worker readback mismatch"));
        }
        fs::rename(temp, path(program))
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
        return Err(format!(
            "Cannot install {source}. Check the file, its SHA-256 and free space."
        ));
    }
    Ok(())
}
