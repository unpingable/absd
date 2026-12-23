//! ABSD file server (`absd-fsd`): the active filesystem writer serves every other
//! process over pre-minted pipe channels (kernel `docs/PROCESS-STARTUP.md`,
//! "File server"). This crate is the part the host can test: the wire
//! protocol, mount-list resolution, and the request dispatcher over
//! `absd-fs`, and what the loop does with the bytes a channel delivered
//! (`inbox`). The polling loop over the kernel's pipes is
//! `ssh/src/fsd_server.rs`.
//!
//! Authority: a channel is a capability. Its record in the server holds a
//! mount list (subtrees, each read-only or read-write) and an open-file
//! table. Paths resolve server-side under the mount list; `..` is taken
//! lexically and cannot leave it; there are no symbolic links. A handle is
//! a number in the channel's own table, so no channel can name another's
//! open file.
//!
//! Coherence: the server runs one request at a time to completion, so
//! every client sees one namespace and one set of file contents. Two
//! writes to the same bytes land in the order the server received them:
//! the later request wins for the bytes both cover, and each `write_at`
//! request is applied whole or not at all. A frame is bound to the holder
//! that wrote it (`proto`: the holder's sequence word and a check over the
//! frame), so a request cut off mid-frame by its holder's death is dropped
//! and can never be completed by the next holder of the channel, whose own
//! first request is taken whole from the boundary it wrote it at
//! (`inbox`).

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod access;
pub mod accounts;
pub mod civil;
pub mod exact_exchange;
pub mod generation;
mod personal_history;
pub use personal_history::provision as provision_personal_history;
pub mod client_startup;
pub mod control;
pub mod config;
pub mod console_text;
pub mod delimit;
pub mod effects;
pub mod inbox;
pub mod journal;
pub mod journal_rpc;
pub mod lease_status;
pub mod lease_service;
pub mod lease_request;
pub mod log;
pub mod maintenance;
pub mod net_status;
pub mod proto;
pub mod readiness;
pub mod recovery;
pub mod repair;
pub mod release;
pub mod resume;
pub mod route;
pub mod session;
pub mod settlement;
#[cfg(test)]
mod route_tests;
#[cfg(test)]
mod wire_golden_tests;
mod server;
pub mod slow;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod split_commit_tests;
pub mod version;
pub mod write_guard;

pub use inbox::{Inbox, Taken};
pub use server::{CONTROL, CommitWork, Event, PipeState, Released, Retry, Server};
