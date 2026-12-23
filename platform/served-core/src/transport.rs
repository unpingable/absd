//! Open the in-process NIC transport and expose its serving contracts.
//! This module owns native engine startup. Served policy and scheduling use the
//! engine-neutral byte-stream and host observations supplied by absd-net.

use absd_net::NetError;
#[cfg(any(target_os = "absd", all(test, feature = "dhcpv4")))]
use absd_net::serve::{Host, Service};

#[cfg(all(target_os = "absd", not(feature = "native-netstack")))]
compile_error!("The ABSD network worker requires native-netstack");

/// Acquire the startup NIC, install the selected policy, then open the engine.
#[cfg(target_os = "absd")]
pub fn open(
    network: crate::etc::Network,
    private_filter: bool,
) -> Result<
    (
        impl Host + Service + absd_net::stream::Service + absd_net::datagram::Service + ReleaseAddress,
        Option<absd_net::PrivateFilter>,
    ),
    String,
> {
    start_with(
        absd_net::NicLink::from_startup(),
        private_filter,
        absd_net::NicLink::with_private_filter,
        |link| open_stack(link, network),
    )
}

#[cfg(any(target_os = "absd", all(test, feature = "dhcpv4")))]
pub trait ReleaseAddress {
    fn release_address(&mut self) -> Option<Result<(), i64>>;
}

#[cfg(any(target_os = "absd", all(test, feature = "dhcpv4")))]
struct TransportStack<L: absd_net::Link>(
    absd_netstack::adapter::NativeStack<absd_net::dhcp::managed::Managed<L>>,
);

#[cfg(any(target_os = "absd", all(test, feature = "dhcpv4")))]
impl<L: absd_net::Link> ReleaseAddress for TransportStack<L> {
    fn release_address(&mut self) -> Option<Result<(), i64>> {
        absd_net::dhcp::managed::Engine::release_dhcp(&mut self.0)
    }
}

#[cfg(any(target_os = "absd", all(test, feature = "dhcpv4")))]
impl<L: absd_net::Link> absd_net::serve::Host for TransportStack<L> {
    fn local_echo(
        &mut self,
        op: absd_net::serve::LocalEcho,
    ) -> absd_net::serve::EchoStatus {
        absd_net::serve::Host::local_echo(&mut self.0, op)
    }
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }
    fn read_link(&self) -> Option<absd_net::LinkReading> {
        absd_net::serve::Host::read_link(&self.0)
    }
    fn link_errors(&self) -> u64 {
        absd_net::serve::Host::link_errors(&self.0)
    }
    fn tx_held(&self) -> bool {
        absd_net::serve::Host::tx_held(&self.0)
    }
    fn no_carrier(&self) -> u64 {
        absd_net::serve::Host::no_carrier(&self.0)
    }
    fn receive_burst(&self) -> (absd_net::NicBackend, usize) {
        absd_net::serve::Host::receive_burst(&self.0)
    }
    fn config(&self) -> absd_net::Config {
        absd_net::serve::Host::config(&self.0)
    }
    fn effective_ipv4(&self) -> Option<absd_net::serve::Ipv4State> {
        absd_net::serve::Host::effective_ipv4(&self.0)
    }
    fn socket_count(&self) -> usize {
        absd_net::serve::Host::socket_count(&self.0)
    }
    fn configuration_busy(&self) -> bool {
        absd_net::serve::Host::configuration_busy(&self.0)
    }
    fn reconfigure_ipv4(&mut self, config: absd_net::Config) -> Result<(), absd_net::NetError> {
        absd_net::dhcp::managed::Engine::set_addressing(&mut self.0, Some(config))
    }
    fn enable_dhcp(&mut self) -> Result<(), absd_net::NetError> {
        #[cfg(not(feature = "dhcpv4"))]
        return Err(absd_net::NetError::Config);
        #[cfg(feature = "dhcpv4")]
        {
            absd_net::dhcp::managed::Engine::set_addressing(&mut self.0, None)?;
            absd_net::dhcp::managed::Engine::drive_dhcp(&mut self.0)
                .map(|_| ())
                .ok_or(absd_net::NetError::Config)
        }
    }
    #[cfg(feature = "dhcpv4")]
    fn dhcp_lease(&self) -> Option<absd_net::serve::DhcpLease> {
        self.0.dhcp_lease()
    }
    fn ipv4_binding(&self) -> absd_net::serve::Ipv4Binding {
        self.0.ipv4_binding()
    }
    fn listener_address(&self, port: u16) -> Option<[u8; 4]> {
        absd_net::serve::Host::listener_address(&self.0, port)
    }
    fn ipv4_source(&self) -> absd_net::serve::Ipv4Source {
        let binding = self.0.ipv4_binding();
        if binding.dhcp {
            absd_net::serve::Ipv4Source::Dhcp
        } else if binding.ipv4.is_some() {
            absd_net::serve::Ipv4Source::Static
        } else {
            absd_net::serve::Ipv4Source::Unconfigured
        }
    }
}

#[cfg(any(target_os = "absd", all(test, feature = "dhcpv4")))]
impl<L: absd_net::Link> absd_net::serve::Service for TransportStack<L> {
    type Listener = absd_netstack::tcp::ListenHandle;
    type Connection = absd_netstack::tcp::TcpHandle;

    fn poll(&mut self) -> bool {
        let changed = self.0.poll();
        absd_net::dhcp::managed::Engine::drive_dhcp(&mut self.0);
        changed
    }
    fn wait(&mut self, max_ms: u64) {
        self.0.wait(max_ms);
        absd_net::dhcp::managed::Engine::drive_dhcp(&mut self.0);
    }
    fn wait_inputs(&mut self, inputs: &[u64], max_ms: u64) -> u64 {
        let ready = absd_net::serve::Service::wait_inputs(&mut self.0, inputs, max_ms);
        absd_net::dhcp::managed::Engine::drive_dhcp(&mut self.0);
        ready
    }
    fn listen(&mut self, port: u16, backlog: usize) -> Result<Self::Listener, absd_net::NetError> {
        self.0.listen(port, backlog)
    }
    fn unlisten(&mut self, listener: Self::Listener) -> Result<(), absd_net::NetError> {
        self.0.unlisten(listener)
    }
    fn accept(&mut self, listener: Self::Listener) -> Option<Self::Connection> {
        self.0.accept(listener)
    }
    fn state(
        &mut self,
        connection: Self::Connection,
    ) -> Result<absd_net::TcpState, absd_net::NetError> {
        self.0.state(connection)
    }
    fn remote(
        &mut self,
        connection: Self::Connection,
    ) -> Result<Option<([u8; 4], u16)>, absd_net::NetError> {
        self.0.remote(connection)
    }
    fn recv(
        &mut self,
        connection: Self::Connection,
        buffer: &mut [u8],
    ) -> Result<usize, absd_net::NetError> {
        self.0.recv(connection, buffer)
    }
    fn send(
        &mut self,
        connection: Self::Connection,
        bytes: &[u8],
    ) -> Result<usize, absd_net::NetError> {
        self.0.send(connection, bytes)
    }
    fn send_room(&mut self, connection: Self::Connection) -> Result<usize, absd_net::NetError> {
        self.0.send_room(connection)
    }
    fn send_queue(&mut self, connection: Self::Connection) -> Result<usize, absd_net::NetError> {
        self.0.send_queue(connection)
    }
    fn may_recv(&mut self, connection: Self::Connection) -> Result<bool, absd_net::NetError> {
        self.0.may_recv(connection)
    }
    fn disable_nagle(&mut self, connection: Self::Connection) -> Result<(), absd_net::NetError> {
        self.0.disable_nagle(connection)
    }
    fn disable_transport_timeout(
        &mut self,
        connection: Self::Connection,
    ) -> Result<(), absd_net::NetError> {
        self.0.disable_transport_timeout(connection)
    }
    fn close_with_timeout(
        &mut self,
        connection: Self::Connection,
        timeout_ms: u64,
    ) -> Result<(), absd_net::NetError> {
        self.0.close_with_timeout(connection, timeout_ms)
    }
    fn close(&mut self, connection: Self::Connection) -> Result<(), absd_net::NetError> {
        self.0.close(connection)
    }
    fn abort(&mut self, connection: Self::Connection) -> Result<(), absd_net::NetError> {
        self.0.abort(connection)
    }
    fn closing_count(&self) -> usize {
        self.0.closing_count()
    }
    fn tcp_transport(
        &self,
        local_port: u16,
        peer: [u8; 4],
        port: u16,
    ) -> Option<absd_net::serve::TcpTransport> {
        absd_net::serve::Service::tcp_transport(&self.0, local_port, peer, port)
    }
}

#[cfg(any(target_os = "absd", all(test, feature = "dhcpv4")))]
impl<L: absd_net::Link> absd_net::datagram::Service for TransportStack<L> {
    fn datagram_bind(
        &mut self,
        grant: absd_net::datagram::Grant,
    ) -> Result<absd_net::datagram::Endpoint, absd_net::datagram::Error> {
        self.0.datagram_bind(grant)
    }
    fn datagram_send(
        &mut self,
        endpoint: absd_net::datagram::Endpoint,
        peer: absd_net::datagram::Address,
        bytes: &[u8],
    ) -> Result<(), absd_net::datagram::Error> {
        self.0.datagram_send(endpoint, peer, bytes)
    }
    fn datagram_receive(
        &mut self,
        endpoint: absd_net::datagram::Endpoint,
        bytes: &mut [u8],
    ) -> Result<(usize, absd_net::datagram::Address), absd_net::datagram::Error> {
        self.0.datagram_receive(endpoint, bytes)
    }
    fn datagram_close(
        &mut self,
        endpoint: absd_net::datagram::Endpoint,
    ) -> Result<(), absd_net::datagram::Error> {
        self.0.datagram_close(endpoint)
    }
}

#[cfg(any(target_os = "absd", all(test, feature = "dhcpv4")))]
impl<L: absd_net::Link> absd_net::stream::Service for TransportStack<L> {
    fn stream_grant(
        &mut self,
        grant: absd_net::stream::Grant,
    ) -> Result<absd_net::stream::Endpoint, absd_net::stream::Error> {
        self.0.stream_grant(grant)
    }
    fn stream_connect(
        &mut self,
        endpoint: absd_net::stream::Endpoint,
    ) -> Result<absd_net::stream::Status, absd_net::stream::Error> {
        self.0.stream_connect(endpoint)
    }
    fn stream_status(
        &mut self,
        endpoint: absd_net::stream::Endpoint,
    ) -> Result<absd_net::stream::Status, absd_net::stream::Error> {
        self.0.stream_status(endpoint)
    }
    fn stream_write(
        &mut self,
        endpoint: absd_net::stream::Endpoint,
        bytes: &[u8],
    ) -> Result<usize, absd_net::stream::Error> {
        self.0.stream_write(endpoint, bytes)
    }
    fn stream_read(
        &mut self,
        endpoint: absd_net::stream::Endpoint,
        bytes: &mut [u8],
    ) -> Result<usize, absd_net::stream::Error> {
        self.0.stream_read(endpoint, bytes)
    }
    fn stream_shutdown_write(
        &mut self,
        endpoint: absd_net::stream::Endpoint,
    ) -> Result<(), absd_net::stream::Error> {
        self.0.stream_shutdown_write(endpoint)
    }
    fn stream_close(
        &mut self,
        endpoint: absd_net::stream::Endpoint,
    ) -> Result<(), absd_net::stream::Error> {
        self.0.stream_close(endpoint)
    }
    fn stream_abort(
        &mut self,
        endpoint: absd_net::stream::Endpoint,
    ) -> Result<(), absd_net::stream::Error> {
        self.0.stream_abort(endpoint)
    }
    fn stream_listen(
        &mut self,
        endpoint: absd_net::stream::Endpoint,
    ) -> Result<absd_net::stream::Status, absd_net::stream::Error> {
        self.0.stream_listen(endpoint)
    }
    fn stream_accept(
        &mut self,
        endpoint: absd_net::stream::Endpoint,
    ) -> Result<absd_net::stream::Status, absd_net::stream::Error> {
        self.0.stream_accept(endpoint)
    }
}

#[cfg(any(target_os = "absd", all(test, feature = "dhcpv4")))]
fn open_stack<L: absd_net::Link>(
    link: L,
    network: crate::etc::Network,
) -> Result<TransportStack<L>, String> {
    let policy = if network.dhcp {
        #[cfg(not(feature = "dhcpv4"))]
        return Err("DHCP unavailable on this engine".into());
        #[cfg(feature = "dhcpv4")]
        None
    } else {
        Some(absd_net::Config {
            address: network.address.into(),
            prefix_len: network.prefix_len,
            gateway: network.gateway.map(Into::into),
            rx_buffer: 64 * 1024,
            tx_buffer: 64 * 1024,
        })
    };
    #[cfg(test)]
    let stack = absd_netstack::adapter::NativeStack::open_managed_with(
        link,
        policy,
        absd_netstack::Secret::from_test_seed(0),
    );
    #[cfg(not(test))]
    let stack = absd_netstack::adapter::NativeStack::open_managed(link, policy);
    stack
        .map(TransportStack)
        .map_err(|error| format!("{error:?}"))
}

#[cfg(target_os = "absd")]
pub fn announce() {
    #[cfg(feature = "native-netstack")]
    {
        // The line scripts/check-native-netstack-elf.py and the native
        // matrices read, whole and first; the neutral one beside it.
        #[cfg(not(feature = "no-ssh"))]
        info!("SSH NET ENGINE absd-netstack");
        info!("SERVED NET ENGINE absd-netstack");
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

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
