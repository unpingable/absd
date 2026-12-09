//! Dedicated direct-peer lifecycle observer. Both entry points use one owner.
use absd_net::{
    Config, NicLink,
    dhcp::{Error, Lease, Owner, Policy},
};
use std::net::Ipv4Addr;

fn report(phase: &str, lease: Lease, config: Config, resolver: [u8; 4]) -> Result<(), String> {
    let address = Ipv4Addr::from(config.address.octets());
    let gateway = config
        .gateway
        .map(|ip| Ipv4Addr::from(ip.octets()))
        .ok_or_else(|| "missing effective route".to_string())?;
    println!(
        "DHCP LIFECYCLE {phase} address={address}/{} router={gateway} resolver={} xid={} request_ms={} renew_ms={} rebind_ms={} expires_ms={}",
        config.prefix_len,
        Ipv4Addr::from(resolver),
        lease.xid,
        lease.request_ms,
        lease.renew_ms,
        lease.rebind_ms,
        lease.expires_ms,
    );
    Ok(())
}

pub(super) fn run() -> Result<(), String> {
    absd_runtime::link_anchor();
    let nic = NicLink::from_startup().map_err(|error| format!("NIC {error:?}"))?;
    let mut owner = Owner::acquire(nic, Policy::direct_lifecycle())
        .map_err(|error| format!("acquire {error:?}"))?;
    let (config, resolver) = owner
        .effective_config()
        .map_err(|error| format!("effective config {error:?}"))?;
    let initial = owner.lease();
    report("ACTIVE", initial, config, resolver)?;
    let outcome = loop {
        match owner.maintain().and_then(|()| owner.wait()) {
            Ok(()) => {}
            Err(Error::Timeout) => break "expired",
            Err(error) => return Err(format!("lifecycle {error:?}")),
        }
        let lease = owner.lease();
        if lease != initial {
            let (config, resolver) = owner
                .effective_config()
                .map_err(|error| format!("renewed config {error:?}"))?;
            report("RENEWED", lease, config, resolver)?;
            break "renewed";
        }
    };
    let observed = absd_runtime::boot_millis();
    owner.retire();
    if !matches!(owner.effective_config(), Err(Error::Retired))
        || !matches!(owner.dns_channel(), Err(Error::Retired))
    {
        return Err("retirement did not fence configuration and delegation".into());
    }
    println!(
        "DHCP LIFECYCLE DONE outcome={outcome} observed_ms={observed} retired=true config=refused grant=refused refused={}",
        owner.refused_frames(),
    );
    Ok(())
}
