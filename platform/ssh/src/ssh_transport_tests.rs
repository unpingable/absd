use super::*;
use std::cell::Cell;

#[test]
fn startup_refusals_keep_the_nic_and_engine_diagnostics_distinct() {
    let touched_engine = Cell::new(false);
    let absent: Result<(_, Option<()>), _> = start_with(
        Err::<(), _>(NetError::NoNic),
        true,
        |_| panic!("no link to filter"),
        |_| {
            touched_engine.set(true);
            Ok::<(), NetError>(())
        },
    );
    assert_eq!(absent, Err("nic: NoNic".into()));
    assert!(!touched_engine.get());

    let refused = start_with(
        Ok(7_u8),
        true,
        |link| (link + 1, ()),
        |link| {
            assert_eq!(link, 8);
            Err::<(), _>(NetError::Nic(-5))
        },
    );
    assert_eq!(refused, Err("stack: Nic(-5)".into()));
}

#[test]
fn startup_installs_only_the_selected_filter_before_opening_the_engine() {
    for enabled in [false, true] {
        let installed = Cell::new(false);
        let result = start_with(
            Ok(false),
            enabled,
            |filtered| {
                assert!(!filtered);
                assert!(!installed.replace(true));
                (true, "same filter observer")
            },
            |filtered| {
                assert_eq!(filtered, enabled);
                assert_eq!(installed.get(), enabled);
                Ok::<_, NetError>("engine")
            },
        );
        assert_eq!(
            result,
            Ok(("engine", enabled.then_some("same filter observer")))
        );
    }
}

#[test]
fn stream_read_keeps_no_progress_fin_and_transport_failure_distinct() {
    assert!(matches!(read_result(Ok(0)), Ok(0)));
    assert!(matches!(read_result(Ok(17)), Ok(17)));
    assert!(matches!(
        read_result(Err(NetError::Finished)),
        Err(InputClose::Eof)
    ));
    assert!(matches!(
        read_result(Err(NetError::Closed)),
        Err(InputClose::Failure)
    ));
}

/// The listener, and whether new SSH connections are accepted, after each
/// applied address or port change. An idle transport opens its own listener.
fn configuration_changes(mut stack: impl AddressOwner + Service) {
    let address = |last: u8| {
        Some(absd_net::Config {
            address: [10, 0, 2, last].into(),
            prefix_len: 24,
            gateway: None,
            rx_buffer: 64 * 1024,
            tx_buffer: 64 * 1024,
        })
    };
    let mut open = None;
    // Static to static, a port change, a rollback to the first address, to
    // DHCP and back to static.
    for (config, port) in [
        (address(20), 22),
        (address(20), 2222),
        (address(15), 22),
        (None, 22),
        (address(15), 22),
    ] {
        if let Some(listener) = open.take() {
            stack.unlisten(listener).unwrap();
        }
        let (listener, listening) = activate(&mut stack, config, port, 4, true).unwrap();
        assert!(listening, "SSH accepts nobody after {config:?} port {port}");
        // With DHCP the listener opens when the lease arrives.
        assert_eq!(listener.is_some(), config.is_some());
        assert_eq!(stack.effective_ipv4().map(|ip| ip.address), config.map(|c| c.address.octets()));
        open = listener;
    }
    stack.unlisten(open.unwrap()).unwrap();

    // Transport down or starting: its start step opens the listener.
    for config in [address(20), None] {
        let (listener, listening) = activate(&mut stack, config, 22, 4, false).unwrap();
        assert!(listener.is_none() && !listening);
    }

    // A refused listen is an error, so the caller rolls back; the retry works.
    assert!(activate(&mut stack, address(20), 0, 4, true).is_err());
    let (listener, listening) = activate(&mut stack, address(15), 22, 4, true).unwrap();
    assert!(listener.is_some() && listening);
}

#[test]
fn an_applied_network_change_keeps_accepting_ssh() {
    let secret = absd_netstack::Secret::from_test_seed(156);
    configuration_changes(
        absd_netstack::adapter::NativeStack::open_managed_with(slirp::Port::default(), None, secret)
            .unwrap(),
    );
}

#[path = "slirp_tests.rs"]
mod slirp;
