//! Human and machine views of the same retained local sample.
use absd_fsd::net_status::{Carrier, Ipv4Source, Listener, Origin, Record};

pub fn summary(record: &Record, age: u64, now: u64, json: bool) -> String {
    render(record, age, now, json, false)
}

/// Deliberately exclude all addresses, identifiers, logs and free text.
pub fn report(record: &Record, age: u64, now: u64) -> String {
    render(record, age, now, false, true)
}

fn render(record: &Record, age: u64, now: u64, json: bool, report: bool) -> String {
    let link = match record.carrier {
        Carrier::Unknown => "unknown",
        Carrier::Down => "down",
        Carrier::Up => "up",
    };
    let (driver, disabled) = match record.disabled {
        None => ("unknown", "null"),
        Some(false) => ("enabled", "false"),
        Some(true) => ("disabled", "true"),
    };
    let listener = match record.listener {
        Listener::Listening => "listening",
        Listener::Draining => "draining",
        Listener::Fault if matches!(record.origin, Origin::Dhcp(_, 0)) => "waiting for lease",
        Listener::Fault => "inactive",
        Listener::Absent => "absent",
    };
    let (dhcp, expired) = match record.origin {
        Origin::Dhcp(phase, expiry) => (phase.word(), expiry != 0 && expiry <= now),
        _ if record.ipv4_source == Ipv4Source::Dhcp => ("phase unavailable", false),
        _ => ("off", false),
    };
    let source = match record.ipv4_source {
        Ipv4Source::Engine => "effective",
        Ipv4Source::Dhcp => "dhcp",
        Ipv4Source::Requested => "requested",
        Ipv4Source::Unknown => "unknown",
    };
    if report {
        let next = match (record.disabled, record.carrier, record.listener) {
            (Some(true), _, _) => "Inspect the driver failure with interfaces.",
            (_, Carrier::Down, _) => "Check the selected port and cable.",
            (_, Carrier::Unknown, _) | (None, _, _) => "Check current driver and link state with interfaces.",
            _ if expired => "Check lease renewal with net-status -v.",
            _ if matches!(record.origin, Origin::Dhcp(_, 0)) => "Check DHCP and the selected interface.",
            (_, _, Listener::Listening) => "Check the destination and host fingerprint on the console.",
            (_, _, Listener::Absent) => "This sample reports no remote transport.",
            #[cfg(feature = "no-ssh")]
            _ => "Check the local service status.",
            #[cfg(not(feature = "no-ssh"))]
            _ => "Check svc status sshd and help ssh at the console.",
        };
        return format!(
            "ABSD network sample ({age} ticks ago)\nLink: {link}   Driver: {driver}\nIPv4 source: {source}   DHCP: {dhcp}{}\nListener: {listener}\nRemote reachability and login were not tested.\n{next}",
            if expired { " (lease deadline passed)" } else { "" },
        );
    }
    let known = record.ipv4_source != Ipv4Source::Unknown;
    let address = known.then(|| {
        format!(
            "{}/{}",
            std::net::Ipv4Addr::from(record.address),
            record.prefix
        )
    });
    let gateway = record
        .gateway
        .filter(|_| known)
        .map(|ip| std::net::Ipv4Addr::from(ip).to_string());
    let port = record.port;
    if json {
        // All strings come from fixed vocabulary or numeric address formatting.
        let nullable =
            |v: Option<String>| v.map_or_else(|| "null".into(), |s| format!(r#""{s}""#));
        let address = nullable(address);
        let gateway = nullable(gateway);
        return format!(
            r#"{{"v":1,"sample_age_ticks":{age},"link":"{link}","disabled":{disabled},"source":"{source}","address":{address},"gateway":{gateway},"dhcp":"{dhcp}","sampled_lease_elapsed":{expired},"listener":"{listener}","port":{port}}}"#
        );
    }
    let address = address.as_deref().unwrap_or("unknown");
    let gateway = gateway
        .as_deref()
        .unwrap_or(if known { "none" } else { "unknown" });
    let label = if source == "requested" {
        "Requested only"
    } else {
        "IPv4"
    };
    let mut text = format!(
        "{label}: {address}\n  Gateway     {gateway}\n  DHCP        {dhcp}"
    );
    if expired {
        text.push_str("\n  Sampled lease deadline passed.");
    }
    text.push_str(&format!(
        "\n\nInterface\n  Link        {link}\n  Driver      {driver}\n\nRemote access\n  Listener         {listener}\n  Configured port  {port}\n\nSample age: {age} ticks"
    ));
    if record.disabled == Some(true) {
        text.push_str("\n\nDriver disabled.\n  Run interfaces for the reason.");
    }
    text
}
