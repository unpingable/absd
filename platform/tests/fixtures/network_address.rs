#[path = "../../src/network_address.rs"]
mod address;
#[path = "../../src/net_status_read.rs"]
mod read;
use absd_fsd::{
    net_status::{Carrier, Listener, Origin, Record},
    proto::{self, Reader, op},
    recovery,
};

fn boot() -> [u8; 32] {
    *b"0123456789abcdef0123456789abcdef"
}
fn sample() -> Record {
    Record {
        boot: boot(),
        recovery: 7,
        start: 90,
        end: 100,
        ipv4_source: absd_fsd::net_status::Ipv4Source::Requested,
        address: [10, 0, 2, 15],
        prefix: 24,
        gateway: Some([10, 0, 2, 2]),
        carrier: Carrier::Up,
        disabled: Some(false),
        origin: Origin::File,
        listener: Listener::Listening,
        port: 22,
        appnet: None,
    }
}
fn ledger(seq: u64, id: [u8; 32]) -> Vec<u8> {
    let mut b = recovery::format_ledger(&recovery::Ledger {
        seq,
        boot: id,
        streak: 1,
    });
    b.resize(recovery::LEDGER_BYTES, 0);
    b
}
#[derive(Clone, Copy)]
enum Fault {
    Timeout,
    Status(i64),
    ExtraBody,
    CountMismatch,
    CountTooLarge,
}
struct Wire {
    now: u64,
    deadline: u64,
    cost: u64,
    calls: Vec<(u8, u64)>,
    handle: u64,
    file: usize,
    data: Vec<Vec<u8>>,
    fault: Option<(usize, Fault)>,
    backwards: bool,
}
impl Wire {
    fn new() -> Self {
        Self {
            now: 100,
            deadline: 0,
            cost: 10,
            calls: vec![],
            handle: 100,
            file: 0,
            data: vec![
                ledger(7, boot()),
                sample().encode().unwrap().to_vec(),
                ledger(7, boot()),
            ],
            fault: None,
            backwards: false,
        }
    }
    fn ops(&self) -> Vec<u8> {
        self.calls.iter().map(|x| x.0).collect()
    }
}
impl address::Rpc for Wire {
    fn now(&self) -> u64 {
        self.now
    }
    fn admit(&mut self, ticks: u64) -> Result<(), String> {
        assert!(self.calls.is_empty());
        self.deadline = self.now + ticks;
        self.calls.push((23, ticks));
        self.now += self.cost;
        if self.backwards {
            self.now = 0;
        }
        if self.fault.is_some_and(|(i, _)| i == 0) {
            Err("VERSION refused".into())
        } else {
            Ok(())
        }
    }
    fn request(&mut self, frame: Vec<u8>, ticks: u64) -> Result<(i64, Vec<u8>), i64> {
        assert!(proto::verify(&frame));
        assert_eq!(
            proto::parse_header(&frame).unwrap().1,
            0,
            "runtime stamps its sequence"
        );
        let mut r = Reader(&frame[proto::HEADER..frame.len() - proto::TRAILER]);
        let code = r.u8().unwrap();
        assert_eq!(
            ticks,
            self.deadline - self.now,
            "remaining total budget, never reset per operation"
        );
        let index = self.calls.len();
        self.calls.push((code, ticks));
        self.now += self.cost;
        let mut reply = match code {
            op::OPEN => {
                assert_eq!(r.u32(), Some(1), "read-only open");
                assert_eq!(
                    r.rest(),
                    if self.file == 1 {
                        b"/var/log/network-status".as_slice()
                    } else {
                        recovery::PROJECTION.as_bytes()
                    }
                );
                (self.handle as i64, vec![])
            }
            op::READ_AT => {
                assert_eq!(r.u64(), Some(self.handle));
                assert_eq!(r.u64(), Some(0));
                assert_eq!(r.u32(), Some(if self.file == 1 { 513 } else { 129 }));
                assert!(r.0.is_empty());
                let data = self.data[self.file].clone();
                (data.len() as i64, data)
            }
            op::CLOSE => {
                assert_eq!(r.u64(), Some(self.handle));
                assert!(r.0.is_empty());
                self.file += 1;
                self.handle += 1;
                (0, vec![])
            }
            _ => panic!("unexpected opcode {code}"),
        };
        if let Some((at, fault)) = self.fault {
            if at == index {
                match fault {
                    Fault::Timeout => return Err(-110),
                    Fault::Status(code) => reply.0 = code,
                    Fault::ExtraBody => reply.1.push(1),
                    Fault::CountMismatch => reply.0 += 1,
                    Fault::CountTooLarge => reply = (514, vec![0; 514]),
                }
            }
        }
        Ok(reply)
    }
}
#[test]
fn exact_read_only_frames_and_one_budget_preserve_bound_sample() {
    let mut rpc = Wire::new();
    let got = address::acquire(&mut rpc, &boot(), 1000).unwrap();
    assert_eq!(got.record, sample());
    assert_eq!(got.age, 100);
    assert_eq!(rpc.ops(), vec![23, 1, 3, 2, 1, 3, 2, 1, 3, 2]);
    assert_eq!(
        rpc.calls.iter().map(|x| x.1).collect::<Vec<_>>(),
        vec![1000, 990, 980, 970, 960, 950, 940, 930, 920, 910]
    );
}
#[test]
fn every_version_open_read_close_timeout_ends_without_any_followup() {
    for at in 0..10 {
        let mut rpc = Wire::new();
        rpc.fault = Some((at, Fault::Timeout));
        assert!(
            address::acquire(&mut rpc, &boot(), 1000).is_err(),
            "position {at}"
        );
        assert_eq!(
            rpc.calls.len(),
            at + 1,
            "no CLOSE or later request after timeout {at}"
        );
    }
}
#[test]
fn negative_server_status_at_each_operation_stops_without_followup() {
    for at in 1..10 {
        let mut rpc = Wire::new();
        rpc.fault = Some((at, Fault::Status(-2)));
        assert!(address::acquire(&mut rpc, &boot(), 1000).is_err());
        assert_eq!(rpc.calls.len(), at + 1);
    }
}
#[test]
fn malformed_open_read_close_replies_stop_before_another_request() {
    for (at, fault) in [
        (1, Fault::ExtraBody),
        (2, Fault::ExtraBody),
        (2, Fault::CountMismatch),
        (2, Fault::CountTooLarge),
        (2, Fault::Status(i64::MAX)),
        (3, Fault::ExtraBody),
        (3, Fault::Status(1)),
    ] {
        let mut rpc = Wire::new();
        rpc.fault = Some((at, fault));
        assert!(address::acquire(&mut rpc, &boot(), 1000).is_err());
        assert_eq!(rpc.calls.len(), at + 1);
    }
}
#[test]
fn zero_is_a_nonnegative_open_handle() {
    let mut rpc = Wire::new();
    rpc.handle = 0;
    assert!(address::acquire(&mut rpc, &boot(), 1000).is_ok());
}
#[test]
fn byte_limits_detect_one_extra_byte_without_close_or_later_file() {
    for (file, bytes, requests) in [(0, 129, 3), (1, 513, 6), (2, 129, 9)] {
        let mut rpc = Wire::new();
        rpc.data[file] = vec![0; bytes];
        assert!(address::acquire(&mut rpc, &boot(), 1000).is_err());
        assert_eq!(rpc.calls.len(), requests);
    }
}
#[test]
fn missing_truncated_and_malformed_samples_preserve_existing_binding_refusals() {
    for (file, bytes, reason, requests) in [
        (0, vec![], "recovery_malformed", 4),
        (0, vec![0; 127], "recovery_malformed", 4),
        (0, vec![0; 128], "recovery_malformed", 4),
        (1, vec![], "sample_malformed", 7),
        (1, vec![0; 511], "sample_malformed", 7),
        (1, vec![0; 512], "sample_malformed", 7),
        (2, vec![0; 128], "recovery_malformed", 10),
    ] {
        let mut rpc = Wire::new();
        rpc.data[file] = bytes;
        assert_eq!(
            address::acquire(&mut rpc, &boot(), 1000).err().unwrap(),
            reason
        );
        assert_eq!(rpc.calls.len(), requests);
    }
}
#[test]
fn changed_recovery_wrong_boot_stale_and_future_are_never_addresses() {
    let mut changed = Wire::new();
    changed.data[2] = ledger(8, boot());
    assert_eq!(
        address::acquire(&mut changed, &boot(), 1000).err().unwrap(),
        "recovery_changed_during_acquisition"
    );
    let other = *b"1123456789abcdef0123456789abcdef";
    let mut wrong_ledger = Wire::new();
    wrong_ledger.data[0] = ledger(7, other);
    assert_eq!(
        address::acquire(&mut wrong_ledger, &boot(), 1000)
            .err()
            .unwrap(),
        "recovery_wrong_boot"
    );
    assert_eq!(wrong_ledger.calls.len(), 4);
    for (record, clock, reason) in [
        (
            {
                let mut r = sample();
                r.boot = other;
                r
            },
            100,
            "wrong_boot",
        ),
        (
            {
                let mut r = sample();
                r.recovery = 8;
                r
            },
            100,
            "stale",
        ),
        (sample(), 4_000_000, "stale"),
        (
            {
                let mut r = sample();
                r.start = 1000;
                r.end = 1100;
                r
            },
            100,
            "invalid_interval",
        ),
    ] {
        let mut rpc = Wire::new();
        rpc.now = clock;
        rpc.data[1] = record.encode().unwrap().to_vec();
        assert_eq!(
            address::acquire(&mut rpc, &boot(), 1000).err().unwrap(),
            reason
        );
    }
}
#[test]
fn all_rpc_time_counts_against_one_total_budget_and_late_reply_is_refused() {
    let mut rpc = Wire::new();
    rpc.cost = 150;
    assert!(address::acquire(&mut rpc, &boot(), 1000).is_err());
    assert_eq!(rpc.ops(), vec![23, 1, 3, 2, 1, 3, 2]);
    let mut end = Wire::new();
    end.cost = 100;
    assert!(
        address::acquire(&mut end, &boot(), 1000).is_err(),
        "last close arriving at deadline is not a fresh sample"
    );
    assert_eq!(end.calls.len(), 10);
}
#[test]
fn invalid_budget_and_backwards_clock_send_no_optional_request() {
    for budget in [0, u64::MAX] {
        let mut rpc = Wire::new();
        assert!(address::acquire(&mut rpc, &boot(), budget).is_err());
        assert!(rpc.calls.is_empty());
    }
    let mut rpc = Wire::new();
    rpc.backwards = true;
    assert!(address::acquire(&mut rpc, &boot(), 1000).is_err());
    assert_eq!(rpc.ops(), vec![23]);
}
