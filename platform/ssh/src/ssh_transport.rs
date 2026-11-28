//! Open the existing in-process NIC transport and expose its serving contracts.
//! Only this module selects the engine. SSH policy and scheduling use the
//! engine-neutral byte-stream and host observations supplied by absd-net.

use crate::conn::InputClose;
use absd_net::NetError;
#[cfg(target_os = "absd")]
use absd_net::serve::{Host, Service};

#[cfg(all(
    target_os = "absd",
    not(any(feature = "smoltcp", feature = "native-netstack"))
))]
compile_error!("sshd needs an engine: the `smoltcp` feature (default) or `native-netstack`");

/// Acquire the startup NIC, install the selected policy, then open the engine.
/// The caller listens and performs its first link observation in its existing order.
/// When both features are enabled the native backend wins, as before. The
/// dedicated single-engine build scripts enforce the linked engine set.
#[cfg(target_os = "absd")]
pub(crate) fn open(
    network: crate::etc::Network,
    private_filter: bool,
) -> Result<
    (
        impl Host + Service + absd_net::stream::Service + absd_net::datagram::Service,
        Option<absd_net::PrivateFilter>,
    ),
    String,
> {
    #[cfg(feature = "native-netstack")]
    let open_engine = absd_netstack::adapter::NativeStack::open_net;
    #[cfg(not(feature = "native-netstack"))]
    let open_engine = absd_net::Stack::open;

    start_with(
        absd_net::NicLink::from_startup(),
        private_filter,
        absd_net::NicLink::with_private_filter,
        |link| {
            open_engine(
                link,
                absd_net::Config {
                    address: network.address.into(),
                    prefix_len: network.prefix_len,
                    gateway: network.gateway.map(Into::into),
                    ..absd_net::Config::qemu_user()
                },
            )
        },
    )
}

#[cfg(target_os = "absd")]
pub(crate) fn announce() {
    // The smoltcp path has no additional startup line.
    #[cfg(feature = "native-netstack")]
    info!("SSH NET ENGINE absd-netstack");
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
pub(crate) fn receive<S: Service>(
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
