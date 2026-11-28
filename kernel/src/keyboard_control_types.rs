//! Process-local keyboard handle payloads shared by handle consumers.
use crate::keyboard::Designation;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    Admin { owner: u64, generation: u64 },
    Claim(Designation),
}
