//! Open the existing in-process NIC transport and expose its serving contracts.
//! This module owns native engine startup. SSH policy and scheduling use the
//! engine-neutral byte-stream and host observations supplied by absd-net.

use crate::conn::InputClose;
use absd_net::NetError;
#[cfg(target_os = "absd")]
use absd_net::serve::Host;
use absd_net::serve::Service;

#[cfg(all(target_os = "absd", not(feature = "native-netstack")))]
compile_error!("The ABSD network worker requires native-netstack");

/// Acquire the startup NIC, install the selected policy, then open the engine.
/// The caller listens and performs its first link observation in its existing order.
#[cfg(target_os = "absd")]
pub fn open(
    network: crate::etc::Addressing,
    private_filter: bool,
    router_probe: absd_net::router::Probe,
) -> Result<
    (
        impl AddressOwner + Host + Service + absd_net::stream::Service + absd_net::datagram::Service,
        Option<absd_net::PrivateFilter>,
    ),
    String,
> {
    let config = static_config(network);
    start_with(
        absd_net::NicLink::from_startup(),
        private_filter,
        absd_net::NicLink::with_private_filter,
        |link| {
            absd_netstack::adapter::NativeStack::open_managed(
                link.with_router_probe(router_probe),
                config,
            )
        },
    )
}

#[cfg(target_os = "absd")]
pub fn static_config(network: crate::etc::Addressing) -> Option<absd_net::Config> {
    let crate::etc::Addressing::Static(net) = network else {
        return None;
    };
    Some(absd_net::Config {
        address: net.address.into(),
        prefix_len: net.prefix_len,
        gateway: net.gateway.map(Into::into),
        rx_buffer: 64 * 1024,
        tx_buffer: 64 * 1024,
    })
}

#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
pub trait AddressOwner: absd_net::serve::Host {
    fn drive_address(&mut self) -> Option<(absd_fsd::net_status::Dhcp, u64)> {
        None
    }
    fn lease_dns(&mut self) -> Option<[u8; 4]> {
        None
    }
    /// Why the last DHCP offer was not used, while no lease is installed.
    fn address_refusal(&self) -> Option<&'static str> {
        None
    }
    fn release_address(&mut self) -> Option<Result<(), i64>> {
        None
    }
    fn replace_address(&mut self, config: Option<absd_net::Config>) -> Result<(), NetError> {
        self.reconfigure_ipv4(config.ok_or(NetError::Config)?)
    }
}

/// The plain-words reason the console gives for an offer that was not used.
pub(crate) fn refusal_reason(refusal: absd_net::dhcp::managed::Refusal) -> &'static str {
    use absd_net::dhcp::managed::Refusal;
    match refusal {
        Refusal::InvalidRouter => "its router address is unusable",
        Refusal::OnLinkSubnet => "it asks for a direct route to a whole network",
        Refusal::InvalidConfig => "the network stack rejected the address configuration",
        Refusal::BadRoutes => "its route list is invalid",
        Refusal::TooManyRoutes => "it needs more routes than the system can install",
        Refusal::RouterIsOurAddress => "its router has the same address as the one offered",
        Refusal::Other => "the offer failed a safety check",
    }
}

impl<T: absd_net::dhcp::managed::Engine> AddressOwner for T {
    fn drive_address(&mut self) -> Option<(absd_fsd::net_status::Dhcp, u64)> {
        use absd_fsd::net_status::Dhcp;
        use absd_net::dhcp::managed::Phase;
        let status = self.drive_dhcp()?;
        let phase = match status.phase {
            Phase::Acquiring => Dhcp::Acquiring,
            Phase::Bound { renew_ms } => Dhcp::BoundWithRenewal(renew_ms),
            Phase::Renewing => Dhcp::Renewing,
            Phase::Rebinding => Dhcp::Rebinding,
            Phase::Expired => Dhcp::Expired,
            Phase::Conflict => Dhcp::Conflict,
            Phase::Nak => Dhcp::Nak,
            Phase::LinkDown => Dhcp::LinkDown,
            Phase::TooShort(seconds) => Dhcp::TooShort(seconds),
        };
        Some((phase, status.expires_ms))
    }
    fn lease_dns(&mut self) -> Option<[u8; 4]> {
        self.lease_resolver()
    }
    fn address_refusal(&self) -> Option<&'static str> {
        self.refusal().map(refusal_reason)
    }
    fn release_address(&mut self) -> Option<Result<(), i64>> {
        self.release_dhcp()
    }
    fn replace_address(&mut self, config: Option<absd_net::Config>) -> Result<(), NetError> {
        self.set_addressing(config)
    }
}

/// Install a changed address or port once the old one has drained. Returns the
/// new listener and whether new SSH connections are accepted from here on.
/// They are only while the SSH transport is `active`: one that is down or
/// still starting opens its own listener. With DHCP there is no listener yet;
/// the lease brings it.
#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
pub fn activate<S: AddressOwner + Service>(
    stack: &mut S,
    address: Option<absd_net::Config>,
    port: u16,
    backlog: usize,
    active: bool,
) -> Result<(Option<S::Listener>, bool), NetError> {
    stack.replace_address(address)?;
    let listener = if active && address.is_some() {
        Some(stack.listen(port, backlog)?)
    } else {
        None
    };
    Ok((listener, active))
}

#[cfg(target_os = "absd")]
pub fn announce() {
    #[cfg(feature = "native-netstack")]
    info!("SSH NET ENGINE absd-netstack");
}

/// Keep the ordered stdout record for init. With DHCP the local prompt
/// can already own the terminal, so init journals later worker output
/// without displaying it. Use the console's prompt-preserving notice path.
pub fn report_listener<C: crate::conn::SessionChild>(
    port: u16,
    authorized: usize,
    dhcp_console: Option<&mut crate::local_console::Manager<C>>,
) {
    use crate::admission::PREAUTH_PER_SOURCE;
    let line = format!(
        "SSH LISTENING port={port} authorized_keys={authorized} preauth_per_source={PREAUTH_PER_SOURCE}"
    );
    info!("{line}");
    if let Some(console) = dhcp_console {
        console.notice(&line);
    }
}

fn start_with<L, T, F, E: std::fmt::Debug>(
    link: Result<L, NetError>,
    private_filter: bool,
    install: impl FnOnce(L) -> (L, F),
    open_engine: impl FnOnce(L) -> Result<T, E>,
) -> Result<(T, Option<F>), String> {
    let link = link.map_err(|error| format!("nic: {error:?}"))?;
    let (link, filter) = if private_filter {
        let (link, filter) = install(link);
        (link, Some(filter))
    } else {
        (link, None)
    };
    let engine = open_engine(link).map_err(|error| format!("stack: {error:?}"))?;
    Ok((engine, filter))
}

/// The transport may be live with nothing ready, may have reached the peer's
/// FIN, or may have failed. Only FIN is a clean SSH input close.
#[cfg(target_os = "absd")]
pub fn receive<S: Service>(
    stack: &mut S,
    stream: S::Connection,
    bytes: &mut [u8],
) -> Result<usize, InputClose> {
    read_result(stack.recv(stream, bytes))
}

fn read_result(result: Result<usize, NetError>) -> Result<usize, InputClose> {
    result.map_err(|error| match error {
        NetError::Finished => InputClose::Eof,
        _ => InputClose::Failure,
    })
}

#[cfg(test)]
#[path = "ssh_transport_tests.rs"]
mod tests;
