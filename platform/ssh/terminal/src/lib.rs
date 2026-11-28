#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! sshd's terminal components (absd-coord #187): the PTY line discipline
//! (`tty`, with bracketed paste and the shell's source records), the
//! plain-input recovery (`plain_input`) and the foreground keyboard
//! producer (`keyboard`). No I/O, no SSH and no platform calls: sshd drives
//! them, and they build and test on their own.

pub mod keyboard;
pub mod plain_input;
pub mod tty;
