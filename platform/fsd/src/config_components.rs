//! One declaration for the configuration fields and wire bounds.
//!
//! [`REQUIRED`] is the number of components every generation must hold.
//! Optional components retain their wire indices: a generation written before
//! one existed has no file for it, and an empty entry grants nothing (for
//! `net-access`: every request refused). Required and optional components may
//! be interleaved so the established four-entry snapshot stays compatible.
pub struct Component {
    pub name: &'static str,
    pub logical: &'static [u8],
    pub filename: &'static str,
    pub optional: bool,
}
/// Components every generation holds: network and hostname.
pub const REQUIRED: usize = 2;
/// The application network policy (`net-access.conf`).
// Unused by some includers of this file.
#[allow(dead_code)]
pub const NET_ACCESS: usize = 4;
#[cfg(not(feature = "no-ssh"))]
const SSHD_LABEL: &str = "sshd";
#[cfg(feature = "no-ssh")]
const SSHD_LABEL: &str = "remote";
#[cfg(not(feature = "no-ssh"))]
const SSHD_LOGICAL: &[u8] = b"/etc/sshd.conf";
#[cfg(feature = "no-ssh")]
const SSHD_LOGICAL: &[u8] = b"/accounts/remote.conf";
#[cfg(not(feature = "no-ssh"))]
const SSHD_FILENAME: &str = "sshd.conf";
#[cfg(feature = "no-ssh")]
const SSHD_FILENAME: &str = "remote.conf";
#[cfg(not(feature = "no-ssh"))]
const AUTHORIZED_LOGICAL: &[u8] = b"/ssh/authorized_keys";
#[cfg(feature = "no-ssh")]
const AUTHORIZED_LOGICAL: &[u8] = b"/accounts/authorized_keys";
pub const COMPONENTS: [Component; 5] = [
    Component {
        name: "network",
        logical: b"/etc/network.conf",
        filename: "network.conf",
        optional: false,
    },
    Component {
        name: SSHD_LABEL,
        logical: SSHD_LOGICAL,
        filename: SSHD_FILENAME,
        optional: true,
    },
    Component {
        name: "authorized-keys",
        logical: AUTHORIZED_LOGICAL,
        filename: "authorized_keys",
        optional: true,
    },
    Component {
        name: "hostname",
        logical: b"/etc/hostname",
        filename: "hostname",
        optional: false,
    },
    Component {
        name: "net-access",
        logical: b"/etc/net-access.conf",
        filename: "net-access.conf",
        optional: true,
    },
];
// The declaration and required-construction paths agree, independently of order.
const _: () = {
    let mut i = 0;
    let mut required = 0;
    while i < COMPONENTS.len() {
        if !COMPONENTS[i].optional {
            required += 1;
        }
        i += 1;
    }
    assert!(required == REQUIRED);
    assert!(COMPONENTS[NET_ACCESS].optional);
    assert!(!COMPONENTS[3].optional);
};
pub const MAX_FILE: usize = 4096;
/// Opcode, revision, and at most one component/length/file tuple per field.
// Unused by fsd itself; ssh includes this file and bounds CONFIG requests with it.
#[allow(dead_code)]
pub const MAX_APPLY_REQUEST: usize = 1 + 8 + COMPONENTS.len() * (1 + 2 + MAX_FILE);
pub const MIN_TRIAL_SECONDS: u16 = 5;
pub const MAX_TRIAL_SECONDS: u16 = 300;
const fn strings(filenames: bool) -> [&'static str; COMPONENTS.len()] {
    let mut out = [""; COMPONENTS.len()];
    let mut i = 0;
    while i < COMPONENTS.len() {
        out[i] = if filenames {
            COMPONENTS[i].filename
        } else {
            COMPONENTS[i].name
        };
        i += 1;
    }
    out
}
const fn paths() -> [&'static [u8]; COMPONENTS.len()] {
    let mut out: [&[u8]; COMPONENTS.len()] = [b""; COMPONENTS.len()];
    let mut i = 0;
    while i < COMPONENTS.len() {
        out[i] = COMPONENTS[i].logical;
        i += 1;
    }
    out
}
pub const LABELS: [&str; COMPONENTS.len()] = strings(false);
pub const NAMES: [&str; COMPONENTS.len()] = strings(true);
pub const PATHS: [&[u8]; COMPONENTS.len()] = paths();
