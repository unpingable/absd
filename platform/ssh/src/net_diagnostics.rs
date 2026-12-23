//! Retain the NIC owner's installed IPv4 and local listener observations.
//! NetWatch supplies the distinct device observation.
use absd_fsd::net_status::{Appnet, Carrier, Ipv4Source, Listener, Origin, Record};
use absd_net::{NetWatch, serve::Ipv4State};

#[path = "../../src/net_status_file.rs"]
mod file;

pub struct Sample {
    pub start: u64,
    pub end: u64,
    pub device_changed: bool,
    pub ipv4: Option<Ipv4State>,
    pub listening: bool,
    pub draining: bool,
}

/// A change of the live grant count alone is published at most this often
/// (raw ticks). A change of policy, generation or capacity is not held back.
pub const GRANT_COUNT_TICKS: u64 = 1000;

pub struct Diagnostics {
    record: Record,
    file: file::SampleFile,
    failure_reported: bool,
    lease_changed: bool,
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
            lease_changed: false,
            appnet: None,
            attempted_appnet: None,
        }
    }

    pub fn set_lease(&mut self, lease: Option<(absd_fsd::net_status::Dhcp, u64)>) {
        let origin = match lease {
            Some((phase, expiry)) => Origin::Dhcp(phase, expiry),
            None if matches!(self.record.origin, Origin::Dhcp(..)) => Origin::File,
            None => return,
        };
        self.lease_changed |= origin != self.record.origin;
        self.record.origin = origin;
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
        let previous_ipv4 = (
            self.record.ipv4_source,
            self.record.address,
            self.record.prefix,
            self.record.gateway,
        );
        let ipv4 = match sample.ipv4 {
            Some(ipv4) => (Ipv4Source::Engine, ipv4.address, ipv4.prefix, ipv4.gateway),
            None => (Ipv4Source::Unknown, [0; 4], 0, None),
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
        self.record.listener = if sample.draining {
            Listener::Draining
        } else if watch.disabled() || !sample.listening {
            Listener::Fault
        } else {
            Listener::Listening
        };
        let appnet_due = self.appnet_due(sample.end);
        self.record.appnet = self.appnet;
        let published = self.file.publish_fresh_at(
            path,
            &self.record,
            std::mem::take(&mut self.lease_changed) || sample.device_changed || ipv4 != previous_ipv4 || appnet_due,
        );
        if appnet_due || matches!(published, Ok(true)) {
            self.attempted_appnet = Some((self.appnet, sample.end));
        }
        match published {
            Ok(true) => self.failure_reported = false,
            Ok(false) => {}
            Err(error) if !self.failure_reported => {
                self.failure_reported = true;
                crate::oplog::notice(&format!("sshd: network diagnostics unavailable: {error}"));
            }
            Err(_) => {}
        }
    }
}
