//! Retain the NIC owner's installed IPv4 and local listener observations.
//! NetWatch supplies the distinct device observation.
use absd_fsd::net_status::{Carrier, Ipv4Source, Listener, Origin, Record};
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

pub struct Diagnostics {
    record: Record,
    file: file::SampleFile,
    failure_reported: bool,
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
            },
            file: file::SampleFile::default(),
            failure_reported: false,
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
        match self.file.publish_fresh_at(
            path,
            &self.record,
            sample.device_changed || ipv4 != previous_ipv4,
        ) {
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
