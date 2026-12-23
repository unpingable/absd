#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! Only this executable holds the live sunset engines on a served boot.
//! An event can borrow a runner until the owner answers. Only the transport
//! waits for that answer. The stable poll loop never waits for this process.
#[cfg(any(test, target_os = "absd"))]
mod engine;
#[cfg(any(test, target_os = "absd"))]
mod transport_wire;
#[cfg(not(target_os = "absd"))]
fn main() {}
#[cfg(target_os = "absd")]
fn main() {
    absd_runtime::link_anchor();
    if engine::serve().is_err() {
        std::process::exit(103)
    }
}
