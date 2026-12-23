//! Local readiness publication, deliberately independent of network progress.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Listener {
    None,
    Ssh,
}

impl Listener {
    fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Ssh => "ssh",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    NoLink,
    DhcpPending,
    Ready,
}

/// Format the readiness line after root construction and local presentation
/// exist. `network` records why this call does not wait for those facilities.
pub fn served_ready_line(
    boot: &str,
    listener: Listener,
    network: Network,
    enrolled: bool,
    authorized_keys: usize,
) -> String {
    let _network_does_not_gate_local_readiness = network;
    format!(
        "SERVED READY boot={boot} listener={} enrolled={} authorized_keys={authorized_keys}",
        listener.word(),
        u8::from(enrolled),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_link_and_no_lease_reach_the_same_local_readiness() {
        for network in [Network::NoLink, Network::DhcpPending, Network::Ready] {
            assert_eq!(
                served_ready_line("0123456789abcdef0123456789abcdef", Listener::None, network, true, 0),
                "SERVED READY boot=0123456789abcdef0123456789abcdef listener=none enrolled=1 authorized_keys=0"
            );
        }
    }

    #[test]
    fn optional_listener_is_reported_without_changing_local_enrollment() {
        assert_eq!(
            served_ready_line("0123456789abcdef0123456789abcdef", Listener::Ssh, Network::Ready, true, 2),
            "SERVED READY boot=0123456789abcdef0123456789abcdef listener=ssh enrolled=1 authorized_keys=2"
        );
    }
}
