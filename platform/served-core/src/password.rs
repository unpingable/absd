//! Private input for the active local terminal. A shell can request this
//! conversation and receive a result, but cannot supply or read a password.
use super::*;
use crate::local_auth::{Derivation, Verifier};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Target { Login, Recovery, Revoke }

enum Phase {
    Distinct(Derivation),
    Current,
    New,
    Repeat,
    Checking(Derivation),
    Saving(Derivation),
}

pub(super) struct Change {
    phase: Phase,
    target: Target,
    invalid: bool,
    line: Vec<u8>,
    first: Vec<u8>,
}

impl Drop for Change {
    fn drop(&mut self) {
        self.line.fill(0);
        self.first.fill(0);
    }
}

impl Change {
    pub(super) fn new(target: Target) -> Self {
        Self {
            target,
            phase: Phase::Current,
            invalid: false,
            line: Vec::with_capacity(128),
            first: Vec::with_capacity(128),
        }
    }

    pub(super) fn deriving(&self) -> bool {
        matches!(self.phase, Phase::Checking(_) | Phase::Saving(_) | Phase::Distinct(_))
    }

    fn input(&mut self, bytes: &[u8], current: &Verifier) -> Action {
        if bytes.contains(&ESCAPE) || bytes.contains(&3) {
            return Action::Stop("Password change cancelled.");
        }
        match &mut self.phase {
            Phase::Checking(job) => {
                return match job.step() {
                    None => Action::Wait,
                    Some(proof) if current.matches(&proof) => {
                        if self.target==Target::Revoke {return Action::Save(None)}
                        self.phase = Phase::New;
                        if self.target==Target::Recovery {
                            return Action::Prompt(b"New recovery password (12-128 printable characters, hidden): ")
                        }
                        Action::Prompt(b"New password (15-128 printable characters, hidden): ")
                    }
                    Some(_) => Action::Wrong,
                };
            }
            Phase::Distinct(job) => return match job.step() {
                None => Action::Wait,
                Some(v) if current.matches(&v) => Action::Stop("Choose a different recovery password."),
                Some(_) => {
                    self.phase = Phase::Repeat;
                    Action::Prompt(b"Repeat new recovery password: ")
                }
            },
            Phase::Saving(job) => return job.step().map_or(Action::Wait, |v|Action::Save(Some(v))),
            _ => {}
        }
        for &byte in bytes {
            match byte {
                b'\r' | b'\n' => {
                    if self.invalid {
                        return Action::Stop("Invalid password. Password unchanged.");
                    }
                    if self.line.is_empty() {
                        continue;
                    }
                    let action = self.submit(current);
                    self.line.fill(0);
                    self.line.clear();
                    return action;
                }
                8 | 127 => {
                    if let Some(last) = self.line.last_mut() {
                        *last = 0;
                        self.line.pop();
                    }
                }
                21 => {
                    self.invalid = false;
                    self.line.fill(0);
                    self.line.clear();
                }
                32..=126 if self.line.len() < 128 => self.line.push(byte),
                // Keep the rest of an invalid line hidden through Enter.
                _ => self.invalid = true,
            }
        }
        Action::Wait
    }

    fn submit(&mut self, current: &Verifier) -> Action {
        match self.phase {
            Phase::Current => {
                let Verifier::Passphrase(salt, _) = current else {
                    return Action::Stop("No local password enrolled.");
                };
                let Some(job) = Derivation::start(&self.line, *salt) else {
                    return Action::Wrong;
                };
                self.phase = Phase::Checking(job);
            }
            Phase::New => {
                if !crate::local_auth::valid_password(&self.line) {
                    return Action::Stop("Invalid password. Password unchanged.");
                }
                self.first.extend_from_slice(&self.line);
                if self.target==Target::Recovery {
                    let Verifier::Passphrase(salt,_) = current else {return Action::Wrong};
                    let Some(job)=Derivation::start(&self.line,*salt) else {return Action::Wrong};
                    self.phase=Phase::Distinct(job);
                    return Action::Wait
                }
                self.phase = Phase::Repeat;
                return Action::Prompt(b"Repeat new password: ");
            }
            Phase::Repeat => {
                if self.line != self.first {
                    return Action::Stop("Passwords did not match. Password unchanged.");
                }
                self.first.fill(0);
                let mut salt = [0; 16];
                if getrandom::fill(&mut salt).is_err() {
                    return Action::Stop("Randomness unavailable. Password unchanged.");
                }
                let Some(job) = Derivation::start(&self.line, salt) else {
                    return Action::Stop("Invalid password. Password unchanged.");
                };
                self.phase = Phase::Saving(job);
            }
            _ => unreachable!(),
        }
        Action::Wait
    }
}

enum Action {
    Wait,
    Prompt(&'static [u8]),
    Wrong,
    Stop(&'static str),
    Save(Option<Verifier>),
}

#[cfg(any(target_os = "absd", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publication {
    Changed,
    Unchanged,
    Unverified,
}

#[cfg(any(target_os = "absd", test))]
impl Publication {
    pub fn checked_reply(
        status: i64,
        payload: &[u8],
        previous: &[u8],
        replacement: &[u8],
        readback: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Self {
        let (record, outcome) = match (status, payload) {
            (0, []) => (replacement, Self::Changed),
            (code, absd_fsd::proto::PASSWD_REFUSED) if code < 0 => (previous, Self::Unchanged),
            _ => return Self::Unverified,
        };
        if readback().as_deref() == Some(record) {
            outcome
        } else {
            Self::Unverified
        }
    }
}

impl<C: SessionChild> Manager<C> {
    pub fn changing(&self) -> bool {
        self.change.is_some()
    }

    #[cfg(any(target_os = "absd", test))]
    pub fn password_pass<S: Spawner<Child = C>>(
        &mut self,
        now: Instant,
        current: &Verifier,
        publish: impl FnOnce(bool, Option<Verifier>) -> Publication,
        spawner: &mut S,
        console: &mut impl Console,
    ) {
        let id = self.active;
        let child = self.sessions[id].child.as_mut().unwrap();
        // A synchronous passwd has no further shell requests until our
        // answer. Retire an exited or disconnected owner before publication.
        if !matches!(child.try_wait(), Ok(None)) || !matches!(child.control_request(now), Ok(None))
        {
            self.change = None;
            self.discard_password_tail = true;
            self.logout(id, now);
            return;
        }
        let mut bytes = [0; 128];
        let read = crate::pipe_read::worth_reading(console.info())
            .then(|| console.read(&mut bytes).ok())
            .flatten()
            .unwrap_or(0);
        let action = self.change.as_mut().unwrap().input(&bytes[..read], current);
        bytes.fill(0);
        let result = match action {
            Action::Wait => None,
            Action::Prompt(prompt) => {
                self.emit(b"\r\n");
                self.emit(prompt);
                None
            }
            Action::Wrong => {
                let delay = self.failed_attempt(now);
                Some((
                    1,
                    format!("Authentication failed; retry in {delay}s. Password unchanged."),
                ))
            }
            Action::Stop(reason) => Some((1, reason.to_string())),
            Action::Save(next) => {
                if !matches!(child.final_wait(), Ok(None)) {
                    self.change = None;
                    self.discard_password_tail = true;
                    self.logout(id, now);
                    return;
                }
                let target=self.change.as_ref().unwrap().target;
                match publish(target!=Target::Login,next) {
                    Publication::Changed => {
                        self.auth_failures = 0;
                        Some((0, match target {
                            Target::Login => "Password changed.",
                            Target::Recovery => "Recovery password set. Store it separately. Login unchanged.",
                            Target::Revoke => "Recovery access revoked. Login unchanged.",
                        }.into()))
                    }
                    Publication::Unchanged => Some((
                        1,
                        "Password unchanged. Keep using your current password.".into(),
                    )),
                    Publication::Unverified => {
                        self.enabled = false;
                        Some((
                            1,
                            "Password change unverified. Restart and check storage before signing in."
                                .into(),
                        ))
                    }
                }
            }
        };
        if let Some((status, message)) = result {
            self.change = None;
            self.discard_password_tail = true;
            self.emit(b"\r\n");
            self.sessions[id]
                .child
                .as_mut()
                .unwrap()
                .control_reply(status, &format!("{message}\n"));
        }
        self.poll_with_seat(now, spawner, false, console.physical_seat());
        self.output(|bytes| console.write(bytes));
    }
}
