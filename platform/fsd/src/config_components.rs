//! One declaration for the existing four configuration fields and wire bounds.
pub struct Component {
    pub name: &'static str,
    pub logical: &'static [u8],
    pub filename: &'static str,
}
pub const COMPONENTS: [Component; 4] = [
    Component {
        name: "network",
        logical: b"/etc/network.conf",
        filename: "network.conf",
    },
    Component {
        name: "sshd",
        logical: b"/etc/sshd.conf",
        filename: "sshd.conf",
    },
    Component {
        name: "authorized-keys",
        logical: b"/ssh/authorized_keys",
        filename: "authorized_keys",
    },
    Component {
        name: "hostname",
        logical: b"/etc/hostname",
        filename: "hostname",
    },
];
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
