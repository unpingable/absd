//! Retain the NIC owner's installed IPv4 and local listener observations.
//! NetWatch supplies the distinct device observation.
use absd_fsd::net_status::{Appnet, Carrier, Ipv4Source, Listener, Origin, Record};
use absd_net::{
    NetWatch,
    serve::{Ipv4Source as EngineSource, Ipv4State},
};

#[path = "../../src/net_status_file.rs"]
mod file;

pub struct Sample {
    pub start: u64,
    pub end: u64,
    pub device_changed: bool,
    pub ipv4: Option<Ipv4State>,
    pub ipv4_source: EngineSource,
    pub listener: Listener,
    pub lease: Option<(absd_fsd::net_status::Dhcp, u64)>,
    pub draining: bool,
}

/// A change of the live grant count alone is published at most this often
/// (raw ticks). A change of policy, generation or capacity is not held back.
pub const GRANT_COUNT_TICKS: u64 = 1000;

pub struct Diagnostics {
    record: Record,
    file: file::SampleFile,
    failure_reported: bool,
    /// The issuer's standing, as last told; `None` publishes version 2.
    appnet: Option<Appnet>,
    /// What the last write attempt carried, and its sample end. A failed
    /// attempt counts: the file's own bounded retry repeats it, this does not.
    attempted_appnet: Option<(Option<Appnet>, u64)>,
}

impl Diagnostics {
    pub fn new(boot: [u8; 32], recovery: u64, explicit: bool, port: u16) -> Self {
        Self {
            record: Record {
                boot,
                recovery,
                start: 0,
                end: 0,
                ipv4_source: Ipv4Source::Unknown,
                address: [0; 4],
                prefix: 0,
                gateway: None,
                carrier: Carrier::Unknown,
                disabled: None,
                origin: if explicit {
                    Origin::File
                } else {
                    Origin::Defaults
                },
                listener: Listener::Listening,
                port,
                appnet: None,
            },
            file: file::SampleFile::default(),
            failure_reported: false,
            appnet: None,
            attempted_appnet: None,
        }
    }

    /// The application network issuer's standing now. The next fresh sample
    /// carries it.
    #[allow(dead_code)]
    pub fn set_appnet(&mut self, appnet: Appnet) {
        self.appnet = Some(appnet);
    }

    /// Whether the application fields alone call for a publication at a
    /// sample ending at `end`.
    fn appnet_due(&self, end: u64) -> bool {
        let Some((attempted, at)) = self.attempted_appnet else {
            return self.appnet.is_some();
        };
        match (attempted, self.appnet) {
            (a, b) if a == b => false,
            (Some(a), Some(b)) if (a.policy, a.generation, a.capacity) == (b.policy, b.generation, b.capacity) => {
                end.checked_sub(at).is_none_or(|age| age >= GRANT_COUNT_TICKS)
            }
            _ => true,
        }
    }

    /// Both observations must have been acquired within the sample interval.
    #[allow(dead_code)]
    pub fn fresh(&mut self, watch: &NetWatch, sample: Sample) {
        self.fresh_to(
            std::path::Path::new(absd_fsd::net_status::PATH),
            watch,
            sample,
        );
    }

    /// The native caller fixes the owner path; host wiring cases use an
    /// isolated local file without acquiring device or service authority.
    pub(crate) fn fresh_to(&mut self, path: &std::path::Path, watch: &NetWatch, sample: Sample) {
        // Lease transitions (including renewal without address change)
        // must not wait for the periodic sample. A managed lease carries
        // the DHCP phase in Origin and the installed address in Engine.
        let previous_origin = self.record.origin;
        self.record.origin = match sample.lease {
            Some((phase, expiry)) => Origin::Dhcp(phase, expiry),
            None if matches!(previous_origin, Origin::Dhcp(..)) => Origin::File,
            None => previous_origin,
        };
        let previous_ipv4 = (
            self.record.ipv4_source,
            self.record.address,
            self.record.prefix,
            self.record.gateway,
        );
        let ipv4 = match (sample.ipv4_source, sample.ipv4) {
            (_, Some(ipv4)) if sample.lease.is_some() => (Ipv4Source::Engine, ipv4.address, ipv4.prefix, ipv4.gateway),
            (EngineSource::Static, Some(ipv4)) => (Ipv4Source::Engine, ipv4.address, ipv4.prefix, ipv4.gateway),
            (EngineSource::Dhcp, Some(ipv4)) => (Ipv4Source::Dhcp, ipv4.address, ipv4.prefix, ipv4.gateway),
            _ => (Ipv4Source::Unknown, [0; 4], 0, None),
        };
        (
            self.record.ipv4_source,
            self.record.address,
            self.record.prefix,
            self.record.gateway,
        ) = ipv4;
        self.record.start = sample.start;
        self.record.end = sample.end;
        self.record.carrier = match watch.carrier() {
            absd_net::Carrier::Unknown => Carrier::Unknown,
            absd_net::Carrier::Down => Carrier::Down,
            absd_net::Carrier::Up => Carrier::Up,
        };
        self.record.disabled = watch.disabled_reading();
        // Absent is reserved for images without a listener port. A
        // configured but unavailable endpoint (including DHCP startup)
        // retains its port and must never be presented as listening.
        self.record.listener = if self.record.port == 0 {
            Listener::Absent
        } else if sample.draining {
            Listener::Draining
        } else if watch.disabled() || sample.listener == Listener::Absent {
            Listener::Fault
        } else {
            sample.listener
        };
        let appnet_due = self.appnet_due(sample.end);
        self.record.appnet = self.appnet;
        let published = self.file.publish_fresh_at(
            path,
            &self.record,
            sample.device_changed || ipv4 != previous_ipv4 || appnet_due
                || self.record.origin != previous_origin,
        );
        if appnet_due || matches!(published, Ok(true)) {
            self.attempted_appnet = Some((self.appnet, sample.end));
        }
        match published {
            Ok(true) => self.failure_reported = false,
            Ok(false) => {}
            Err(error) if !self.failure_reported => {
                self.failure_reported = true;
                crate::oplog::notice(&format!("{}: network diagnostics unavailable: {error}", crate::presentation::COMPONENT));
            }
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use absd_fsd::net_status::Dhcp;

    #[test]
    fn listener_and_lease_transitions_reach_the_retained_file() {
        let dir = std::env::temp_dir().join(format!("served-net-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("status");
        let boot = *b"0123456789abcdef0123456789abcdef";
        let mut d = Diagnostics::new(boot, 1, true, 22);
        let read = || Record::parse(&std::fs::read(&path).unwrap()).unwrap();
        let watch = NetWatch::new();
        let sample = |phase, expiry, draining| Sample {
            start: 1, end: 2, device_changed: false,
            ipv4: (expiry != 0).then_some(Ipv4State {
                address: [192, 0, 2, 4], prefix: 24, gateway: None,
            }),
            ipv4_source: EngineSource::Dhcp,
            listener: Listener::Absent,
            lease: Some((phase, expiry)),
            draining,
        };
        d.fresh_to(&path, &watch, sample(Dhcp::Acquiring, 0, false));
        assert_eq!((read().listener, read().port), (Listener::Fault, 22));
        for (phase, end) in [(Dhcp::BoundWithRenewal(40), 80), (Dhcp::Renewing, 80), (Dhcp::Expired, 0)] {
            d.fresh_to(&path, &watch, sample(phase, end, false));
            assert_eq!(read().origin, Origin::Dhcp(phase, end));
        }
        let mut local = Diagnostics::new(boot, 1, true, 0);
        local.fresh_to(&path, &watch, sample(Dhcp::Acquiring, 0, true));
        assert_eq!((read().listener, read().port), (Listener::Absent, 0));
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
