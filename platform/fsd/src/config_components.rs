//! One declaration for the configuration fields and wire bounds.
//!
//! The first [`REQUIRED`] components are in every generation and every
//! snapshot. The ones after them are optional: a generation written before
//! one existed has no file for it, and a snapshot from a peer that does not
//! know it has no entry for it. Both read as empty, and an empty optional
//! component grants nothing (for `net-access`: every request refused).
pub struct Component {
    pub name: &'static str,
    pub logical: &'static [u8],
    pub filename: &'static str,
    pub optional: bool,
}
/// Components every generation holds and every snapshot carries.
pub const REQUIRED: usize = 4;
/// The application network policy (`net-access.conf`), the one optional component.
// Unused by some includers of this file.
#[allow(dead_code)]
pub const NET_ACCESS: usize = 4;
pub const COMPONENTS: [Component; 5] = [
    Component {
        name: "network",
        logical: b"/etc/network.conf",
        filename: "network.conf",
        optional: false,
    },
    Component {
        name: "sshd",
        logical: b"/etc/sshd.conf",
        filename: "sshd.conf",
        optional: false,
    },
    Component {
        name: "authorized-keys",
        logical: b"/ssh/authorized_keys",
        filename: "authorized_keys",
        optional: false,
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
// Optional components trail the required ones: the wire and the store rely on it.
const _: () = {
    let mut i = 0;
    while i < COMPONENTS.len() {
        assert!(COMPONENTS[i].optional == (i >= REQUIRED));
        i += 1;
    }
    assert!(COMPONENTS[NET_ACCESS].optional);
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
