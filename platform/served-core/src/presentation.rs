//! The names this build's worker prints.
//!
//! The SSH build keeps every line its existing consumers read, byte for
//! byte: the `sshd:` notice prefix, the `SSH` record tag, the `sshd` service
//! name. A `no-ssh` build prints the neutral names and contains none of the
//! legacy ones. The readiness contract lines (`SERVED READY`, `SERVED
//! RECOVERY`, `SERVED NET`) are neutral in both and stand beside the legacy
//! lines in the SSH build.
//!
//! One selection for the whole worker: every module formats through these
//! constants, so a line cannot be legacy in one module and neutral in the
//! next.

/// The prefix of an operator notice (`sshd: ...`) and the service name.
#[cfg(not(feature = "no-ssh"))]
pub const COMPONENT: &str = "sshd";
#[cfg(feature = "no-ssh")]
pub const COMPONENT: &str = "served";

/// How a sentence refers to the worker.
#[cfg(not(feature = "no-ssh"))]
pub const NOUN: &str = "sshd";
#[cfg(feature = "no-ssh")]
pub const NOUN: &str = "worker";

/// When a contradicted file-server rebind clears.
#[cfg(not(feature = "no-ssh"))]
pub const RESTARTS: &str = "sshd restarts";
#[cfg(feature = "no-ssh")]
pub const RESTARTS: &str = "the worker restarts";

/// The tag of a machine-read record (`SSH NET ...`).
#[cfg(not(feature = "no-ssh"))]
pub const TAG: &str = "SSH";
#[cfg(feature = "no-ssh")]
pub const TAG: &str = "SERVED";

/// Whether this build prints the legacy lines at all.
pub const LEGACY: bool = cfg!(not(feature = "no-ssh"));

/// The neutral carrier line. The SSH build prints it beside `SSH NET`.
/// The IPv4 binding in force, as the engine reports it, with the listener
/// derived from it: printed on the worker's first pass and on every change
/// of the binding, in both builds.
///
/// `listening` is `None` when nothing listens (a no-SSH image, or between a
/// configuration's retirement and its activation), else the port and the
/// address the listener is bound to: the installed address, never the
/// wildcard, and `parked` while there is none.
pub fn net_config_line(binding: &absd_net::serve::Ipv4Binding, listening: Option<(u16, Option<[u8; 4]>)>) -> String {
    let dotted = |ip: [u8; 4]| format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
    let source = if binding.dhcp { "dhcp" } else { "static" };
    let listener = match listening {
        None => "none".to_string(),
        Some((port, Some(address))) => format!("{port}@{}", dotted(address)),
        Some((port, None)) => format!("{port}@parked"),
    };
    match binding.ipv4 {
        Some(ipv4) => format!(
            "SERVED NET CONFIG source={source} state=bound address={}/{} gateway={} resolver={} listener={listener} generation={}",
            dotted(ipv4.address),
            ipv4.prefix,
            ipv4.gateway.map_or("none".to_string(), dotted),
            binding.resolver.map_or("none".to_string(), dotted),
            binding.generation
        ),
        None => format!(
            "SERVED NET CONFIG source={source} state=unbound address=none gateway=none resolver=none listener={listener} generation={}",
            binding.generation
        ),
    }
}

pub fn net_lines(fields: &str) -> Vec<String> {
    let mut lines = Vec::with_capacity(2);
    if LEGACY {
        lines.push(format!("SSH NET {fields}"));
    }
    lines.push(format!("SERVED NET {fields}"));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "no-ssh"))]
    #[test]
    fn the_ssh_build_keeps_the_legacy_carrier_line_first_and_adds_the_neutral_one() {
        assert_eq!((COMPONENT, NOUN, TAG), ("sshd", "sshd", "SSH"));
        assert_eq!(
            net_lines("link=up errors=0"),
            ["SSH NET link=up errors=0", "SERVED NET link=up errors=0"]
        );
    }

    #[cfg(feature = "no-ssh")]
    #[test]
    fn a_no_ssh_build_prints_only_neutral_names() {
        assert_eq!((COMPONENT, NOUN, TAG), ("served", "worker", "SERVED"));
        assert_eq!(net_lines("link=down errors=0"), ["SERVED NET link=down errors=0"]);
    }
}
