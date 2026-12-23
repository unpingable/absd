//! Local key enrollment. The session owner validates every request and owns
//! the offer. Only this shell retains the opaque handle between commands.
#[cfg(not(feature="no-ssh"))]
use super::{Host, STATUS_USAGE, SessionRequest, Shell, resolve};
use std::io::{self, Write};
#[cfg(not(feature="no-ssh"))]
use std::io::Read;

#[cfg(not(feature="no-ssh"))]
pub(super) const HELP: &str = "\
Enable SSH from the local console with your first Ed25519 public key.
  ssh-enroll file PATH  Read the public key from a local file.
  ssh-enroll IP         Fetch /key from a LAN computer on port 8080.
                        Use IP:PORT to change port. Never offer a private key.
Compare the full SHA256 fingerprint with ssh-keygen -lf KEY.pub on the client.
  ssh-enroll confirm CODE   Only if it matches. This also requests startup.
  ssh-enroll cancel         Discard the offer.
  svc status sshd           Check whether the service is running.
  svc start sshd            Start an enrolled service from the console.
  net-status                Check the address and listener.
Check the host fingerprint locally before trusting the first connection.
See man afterboot for details.
";

pub(super) fn reply(dest: &mut dyn Write, text: &str, line: bool) -> io::Result<()> {
    dest.write_all(text.as_bytes())?;
    if line && !text.is_empty() && !text.ends_with('\n') {
        dest.write_all(b"\n")?;
    }
    Ok(())
}

#[cfg(not(feature="no-ssh"))]
fn token(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

#[cfg(not(feature="no-ssh"))]
fn start_target(status: &str) -> Option<&str> {
    generation_in(status, "state=offline")
}

#[cfg(not(feature="no-ssh"))]
fn generation_in<'a>(status: &'a str, state: &str) -> Option<&'a str> {
    let mut fields = status.split_ascii_whitespace();
    if fields.next()? != "service=sshd" || fields.next()? != state {
        return None;
    }
    let generation = fields.next()?.strip_prefix("generation=")?;
    if !generation.bytes().all(|b| b.is_ascii_digit())
        || generation.parse::<u64>().ok()? == 0
        || fields.any(|f| {
            f.starts_with("generation=") || f.starts_with("service=") || f.starts_with("state=")
        })
    {
        return None;
    }
    Some(generation)
}

#[cfg(not(feature="no-ssh"))]
impl<H: Host> Shell<H> {
    pub(super) fn enroll(
        &mut self,
        args: &[String],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        match self.enroll_inner(args, out, err) {
            Ok(status) => status,
            Err(e) => {
                let _ = writeln!(err, "ssh-enroll: {e}");
                1
            }
        }
    }

    fn enroll_inner(
        &mut self,
        args: &[String],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> io::Result<i32> {
        let words: Vec<_> = args.iter().map(String::as_str).collect();

        if matches!(words.as_slice(), [] | ["help"] | ["--help"]) {
            return Ok(super::write_text(out, err, HELP));
        }
        let mut offer = false;
        let mut request = match words.as_slice() {
            ["confirm", _] | ["cancel"] if self.enrollment.is_none() => {
                writeln!(err, "ssh-enroll: no pending offer in this shell")?;
                return Ok(1);
            }
            ["confirm", code] if !code.is_empty() && code.bytes().all(|b| b.is_ascii_graphic()) => {
                let handle = self.enrollment.take().unwrap();
                format!("KEY1YES {handle} {code}").into_bytes()
            }
            ["cancel"] => format!("KEY1CANCEL {}", self.enrollment.take().unwrap()).into_bytes(),
            ["start"] => b"KEY1START".to_vec(),
            ["file", path] => {
                self.enrollment = None;
                offer = true;
                let file = self.host.open_read(&resolve(&self.cwd, path))?;
                let mut bytes = b"KEY1FILE ".to_vec();
                let n = file.take(1025).read_to_end(&mut bytes)?;
                if !(1..=1024).contains(&n) {
                    writeln!(
                        err,
                        "ssh-enroll: public key file must contain 1..1024 bytes"
                    )?;
                    return Ok(STATUS_USAGE);
                }
                bytes
            }
            [address] if !matches!(*address, "file" | "confirm") => {
                self.enrollment = None;
                offer = true;
                format!("KEY1GET {address}").into_bytes()
            }
            _ => {
                writeln!(
                    err,
                    "usage: ssh-enroll IP[:PORT] | file PATH | confirm CODE | cancel | start"
                )?;
                return Ok(STATUS_USAGE);
            }
        };
        for attempt in 0..=150 {
            let (status, text) = self
                .host
                .session_request(SessionRequest::Configuration(&request))?;
            if status != 0 {
                reply(err, &text, true)?;
                return Ok(status);
            }
            if let Some(handle) = text.trim_end().strip_prefix("WAIT ") {
                if !offer || !token(handle) {
                    return Err(io::Error::other("invalid pending reply"));
                }
                if attempt == 150 {
                    let cancel = format!("KEY1CANCEL {handle}");
                    let _ = self
                        .host
                        .session_request(SessionRequest::Configuration(cancel.as_bytes()));
                    writeln!(err, "ssh-enroll: timed out. No confirmation sent.")?;
                    return Ok(1);
                }
                self.host.pause(100);
                request = format!("KEY1POLL {handle}").into_bytes();
                continue;
            }
            if let Some(ready) = text.strip_prefix("READY ") {
                let Some((handle, prompt)) = ready.split_once('\n') else {
                    return Err(io::Error::other("missing enrollment prompt"));
                };
                if !offer || !token(handle) || prompt.trim().is_empty() {
                    return Err(io::Error::other("invalid enrollment reply"));
                }
                reply(out, prompt, true)?;
                self.enrollment = Some(handle.into());
                return Ok(0);
            }
            if request == b"KEY1START" && text.trim() == "APPLYING" {
                if attempt == 150 {
                    writeln!(
                        err,
                        "ssh-enroll: still applying. Check config show, then run ssh-enroll start."
                    )?;
                    return Ok(1);
                }
                self.host.pause(100);
                continue;
            }
            reply(out, &text, true)?;
            if request.starts_with(b"KEY1YES ") {
                // The commit is single-shot. Only poll its activation.
                request = b"KEY1START".to_vec();
                continue;
            }
            return if request == b"KEY1START" {
                self.start_enrolled(out, err)
            } else {
                Ok(0)
            };
        }
        unreachable!()
    }

    pub(super) fn start_enrolled(&mut self, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<i32> {
        let mut bytes = Vec::new();
        let rc = self.service(&["status".into(), "sshd".into()], &mut bytes, err);
        if rc != 0 {
            return Ok(rc);
        }
        let line =
            std::str::from_utf8(&bytes).map_err(|_| io::Error::other("invalid sshd status"))?;
        if let Some(generation) = start_target(line) {
            let rc = self.service(
                &["start".into(), format!("sshd@{generation}")],
                &mut io::sink(),
                err,
            );
            if rc != 0 {
                if rc == 3 {
                    writeln!(err, "SSH startup outcome unknown.")?;
                }
                writeln!(
                    err,
                    "Check svc status sshd and svc history sshd before retrying."
                )?;
                return Ok(rc);
            }
        } else if let Some(generation) = generation_in(line, "state=starting") {
            writeln!(out, "SSH is already starting. Waiting for the listener...")?;
            for _ in 0..50 {
                self.host.pause(100);
                let mut status = Vec::new();
                let rc = self.service(&["status".into(), "sshd".into()], &mut status, err);
                if rc != 0 {
                    return Ok(rc);
                }
                let text = std::str::from_utf8(&status)
                    .map_err(|_| io::Error::other("invalid sshd status"))?;
                if generation_in(text, "state=running") == Some(generation) {
                    return listener_advice(out);
                }
                if generation_in(text, "state=starting") != Some(generation) {
                    writeln!(err, "SSH state changed. Check svc status sshd.")?;
                    return Ok(1);
                }
            }
            writeln!(err, "SSH is still starting. Check svc status sshd.")?;
            return Ok(3);
        } else if generation_in(line, "state=running").is_none() {
            writeln!(
                err,
                "Cannot start SSH in this state. Check svc status sshd."
            )?;
            return Ok(1);
        }
        listener_advice(out)
    }
}

#[cfg(not(feature="no-ssh"))]
fn listener_advice(out: &mut dyn Write) -> io::Result<i32> {
    writeln!(out, "SSH is running. Check net-status for the address. Compare the client host fingerprint with grep SHA256 /var/log/sshd before connecting.")?;
    Ok(0)
}

#[cfg(test)]
#[cfg(not(feature="no-ssh"))]
mod tests {
    use super::*;

    #[test]
    fn exact_offline_generation_only() {
        assert_eq!(
            start_target("service=sshd state=offline generation=9 pid=0\n"),
            Some("9")
        );
        for status in [
            "service=logd state=offline generation=9",
            "service=sshd state=running generation=9",
            "service=sshd state=offline generation=9 generation=10",
            "service=sshd state=offline generation=9;exit",
            "service=sshd state=offline generation=0",
        ] {
            assert_eq!(start_target(status), None);
        }
    }

    #[test]
    fn tokens_and_config_line_endings() {
        assert!(token("0123456789abcdef0123456789abcdef"));
        assert!(!token("beef123"));
        assert!(!token("aa bb"));
        assert!(!token(""));
        let mut buf = Vec::new();
        reply(&mut buf, "ok", true).unwrap();
        reply(&mut buf, "refused\n", true).unwrap();
        reply(&mut buf, "other", false).unwrap();
        assert_eq!(buf, b"ok\nrefused\nother");
    }
}
