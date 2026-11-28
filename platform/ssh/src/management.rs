//! #234 no-spawn management control (owner decision 2026-11-20). A session
//! authenticated with an `/ssh/admin_keys` key may run only these exec
//! words, and sshd answers them itself, with no child, shell or file-server
//! binding:
//!
//! - `status`: capacity by class, the session-start owner's state, endings.
//! - `sessions`: every live connection, with its id and incarnation.
//! - `reclaim ID INCARNATION`: end exactly that connection incarnation.
//!   Connection ids are never reused within one sshd run. The incarnation
//!   is a random word per connection, so a stale or recycled id from an
//!   earlier sshd run refuses. Success means the end was requested: the
//!   child is ended through the existing END path, and its resources are
//!   released as that session retires. It never means "reclaimed".
//! - `fsd-rebind`: while session starts are held fenced or unreconciled,
//!   replace sshd's file-server control channel in place with its standby
//!   (lane fsd-release-20261120). The held request is settled exactly from
//!   the file server's record; no session or open file is touched.
use std::time::Instant;

use crate::capacity::Class;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request { Status, Sessions, Reclaim { id: u64, incarnation: u32 }, FsdRebind }

pub const USAGE: &str = "management sessions run: status | sessions | reclaim ID INCARNATION | fsd-rebind\n";

pub fn parse(command: &str) -> Result<Request, String> {
    let words: Vec<&str> = command.split_ascii_whitespace().collect();
    match words.as_slice() {
        ["status"] => Ok(Request::Status),
        ["sessions"] => Ok(Request::Sessions),
        ["fsd-rebind"] => Ok(Request::FsdRebind),
        ["reclaim", id, incarnation] => {
            let id = id.parse::<u64>().map_err(|_| format!("reclaim: {id:?} is not a session id\n"))?;
            let incarnation = u32::from_str_radix(incarnation, 16)
                .map_err(|_| format!("reclaim: {incarnation:?} is not an incarnation (8 hex digits)\n"))?;
            Ok(Request::Reclaim { id, incarnation })
        }
        _ => Err(USAGE.to_string()),
    }
}

/// A connection as management sees and acts on it.
pub trait Managed {
    fn id(&self) -> u64;
    fn incarnation(&self) -> u32;
    fn class(&self) -> Option<Class>;
    fn ending(&self) -> bool;
    /// One line describing this connection for `sessions`.
    fn describe(&mut self, now: Instant) -> String;
    fn take_request(&mut self) -> Option<Request>;
    fn answer(&mut self, text: String, code: u32);
    /// Request this connection's end (its child through END).
    fn reclaim(&mut self);
}

/// The owner's view for `status`.
pub struct Census { pub max_connections: usize, pub starts: String, pub endings: usize }

/// Answer every pending request. Returns whether any was answered. Tests
/// only: sshd answers through [`serve_with`], with its start owner.
#[cfg(test)]
pub fn serve(conns: &mut [&mut dyn Managed], census: &Census, now: Instant) -> bool {
    serve_with(conns, census, now, &mut || ("fsd-rebind: refused: no recovery in this build\n".into(), 1))
}

/// [`serve`], with `rebind` answering `fsd-rebind` (the start owner's).
pub fn serve_with(conns: &mut [&mut dyn Managed], census: &Census, now: Instant, rebind: &mut dyn FnMut() -> (String, u32)) -> bool {
    let requests: Vec<(usize, Request)> = conns.iter_mut().enumerate()
        .filter_map(|(index, conn)| conn.take_request().map(|request| (index, request))).collect();
    for &(index, request) in &requests {
        // Only an authenticated management connection may have a request.
        if conns[index].class() != Some(Class::Management) {
            conns[index].answer("management: refused: not a management session\n".into(), 1);
            continue;
        }
        let (text, code) = match request {
            Request::Status => (status(conns, census), 0),
            Request::Sessions => {
                let mut text = String::from("ID INCARNATION CLASS STATE AGE DETAIL\n");
                for conn in conns.iter_mut() { text.push_str(&conn.describe(now)); text.push('\n'); }
                (text, 0)
            }
            Request::Reclaim { id, incarnation } => reclaim(conns, index, id, incarnation),
            Request::FsdRebind => rebind(),
        };
        conns[index].answer(text, code);
    }
    !requests.is_empty()
}

fn status(conns: &[&mut dyn Managed], census: &Census) -> String {
    let live: Vec<&&mut dyn Managed> = conns.iter().filter(|conn| !conn.ending()).collect();
    let count = |class| live.iter().filter(|conn| conn.class() == class).count();
    format!(
        "ordinary {}/{} management {}/{} pre-auth {} sockets {}/{}\nsession starts: {}\nendings in progress: {}\n",
        count(Some(Class::Ordinary)), census.max_connections,
        count(Some(Class::Management)), crate::capacity::MANAGEMENT_SLOTS,
        count(None), live.len(), crate::capacity::sockets(census.max_connections),
        census.starts, census.endings,
    )
}

fn reclaim(conns: &mut [&mut dyn Managed], requester: usize, id: u64, incarnation: u32) -> (String, u32) {
    let Some(target) = conns.iter().position(|conn| conn.id() == id) else {
        return (format!("reclaim: refused: no session {id}\n"), 1);
    };
    let conn = &mut conns[target];
    if conn.incarnation() != incarnation {
        return (format!("reclaim: refused: session {id} is not incarnation {incarnation:08x}\n"), 1);
    }
    if target == requester {
        return (format!("reclaim: refused: session {id} is this management session\n"), 1);
    }
    if conn.class() == Some(Class::Management) {
        return (format!("reclaim: refused: session {id} is a management session\n"), 1);
    }
    if conn.ending() {
        return (format!("reclaim: session {id} is already ending\n"), 0);
    }
    conn.reclaim();
    (format!("reclaim: session {id} end requested; its child ends through END and its resources are released as it retires (sessions shows it until then)\n"), 0)
}

#[cfg(test)]
#[path = "management_tests.rs"]
mod tests;
