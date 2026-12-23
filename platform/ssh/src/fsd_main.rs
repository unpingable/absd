#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! `absd-fsd`, the file server of an `fsd` durable boot (kernel
//! `docs/PROCESS-STARTUP.md`, "File server"; dispatcher and protocol in the
//! platform's `fsd/` crate). Init starts it without the spawn right, with
//! the only read-write block handle of the boot and the server ends of
//! every channel it minted: channel 0 is the control channel (sshd's), the
//! others are client slots sshd binds to sessions.
//!
//! Before serving it prepares the filesystem with its own authority:
//! `/tmp`, `/home/operator` and `/accounts` exist. In an SSH image the host
//! key seed `/ssh/host_ed25519_seed` is provisioned when entropy permits.
//! Explicit regeneration requires fresh entropy before serving. No session
//! binding can include `/accounts` or `/ssh`; the worker's control channel sees both read-only.
//! Then it checks the selected release (`/absd/selected` and the record
//! `/releases/<id>/release`, `docs/RELEASE.md`) against its own compiled
//! identity, printing `RELEASE OK release=<id>` or exiting 3 after
//! `RELEASE REFUSED reason=<reason>`, and serves `/bin` and `/share` from
//! that release's tree; no channel ever reaches `/releases` itself.
//!
//! The loop polls every channel with `pipe_info` (there is no wait on
//! many), serves one complete request at a time, and writes replies as the
//! reply pipes have room. It stops, committing, when the control channel's
//! last writer is gone (sshd ended).

// Account preparation, the control mount and verifier lookup must agree.
#[cfg(all(target_os = "absd", not(any(feature = "ssh", feature = "no-ssh"))))]
compile_error!("select either ssh or no-ssh for the native worker and file server");
#[cfg(all(target_os = "absd", feature = "ssh", feature = "no-ssh"))]
compile_error!("ssh and no-ssh are mutually exclusive");

#[path = "../../src/stderr_line.rs"]
mod stderr_line;

#[cfg(target_os = "absd")]
include!("fsd_server.rs");

#[cfg(all(target_os = "absd", feature = "regenerate-host-key"))]
mod fsd_regenerate_mode;

#[cfg(all(target_os = "absd", not(feature = "regenerate-host-key")))]
use absd_runtime::link_anchor;
#[cfg(all(target_os = "absd", feature = "regenerate-host-key"))]
use fsd_regenerate_mode::link_anchor;

#[cfg(not(target_os = "absd"))]
fn main() {
    stderr_line::line("absd-fsd serves an ABSD block device; it does not run elsewhere".into());
    std::process::exit(2);
}

#[cfg(any(target_os = "absd", test))]
use absd_served_core::local_auth;
#[cfg(any(target_os = "absd", test))]
mod readonly;
