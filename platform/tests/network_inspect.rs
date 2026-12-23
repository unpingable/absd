#[path = "../src/network_inspect.rs"]
mod inspect;
use inspect::{
    Action, Tool, decode_candidate, decode_nic, parse_args, render_counters, render_interface,
};
const UNKNOWN: u64 = u64::MAX;
fn put(raw: &mut [u8; 256], at: usize, value: u64) {
    raw[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
}
fn nic() -> [u8; 256] {
    let mut raw = [0; 256];
    for (i, v) in [
        (0, 1),
        (1, 2),
        (2, 40),
        (3, 1),
        (4, 1),
        (5, 0),
        (6, 1),
        (7, UNKNOWN),
        (8, 24),
        (9, 42),
        (11, 7),
        (12, 2),
        (13, 3),
        (14, 9),
        (15, 4),
        (16, 5),
        (17, UNKNOWN),
        (18, UNKNOWN),
    ] {
        put(&mut raw, i, v);
    }
    raw[80..86].copy_from_slice(&[0x52, 0x54, 0, 0x12, 0x34, 0x56]);
    raw
}
fn candidate() -> [u8; 256] {
    let mut raw = [0; 256];
    for (i, v) in [
        (0, 1),
        (1, 3),
        (2, 41),
        (3, 0),
        (4, 24),
        (5, 0x8086),
        (6, 0x100e),
        (7, 0),
        (8, 3),
    ] {
        put(&mut raw, i, v);
    }
    raw
}
fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}
#[test]
fn healthy_current_device_has_observed_identity_and_raw_counts() {
    let n = decode_nic(&nic(), 39, 43).unwrap();
    assert!(n.initialized);
    assert_eq!(n.pci, Some(24));
    assert_eq!(n.mac, Some([0x52, 0x54, 0, 0x12, 0x34, 0x56]));
    let c = n.counters.unwrap();
    assert_eq!(c.rx_frames, 7);
    assert_eq!(c.tx_frames, 9);
    let text = render_interface(&n);
    assert!(text.contains("pci=00:03.0"));
    assert!(text.contains("driver=e1000"));
    assert!(text.contains("carrier=up"));
    assert!(text.contains("52:54:00:12:34:56"));
    assert!(text.contains("administrative=unknown"));
    assert!(text.contains("MTU=unknown"));
    let counts = render_counters(&n);
    assert!(counts.contains("driver=e1000"));
    assert!(counts.contains("52:54:00:12:34:56"));
}
#[test]
fn absent_nic_default_backend_does_not_invent_device_or_zero_counters() {
    let mut raw = nic();
    put(&mut raw, 4, 0);
    put(&mut raw, 5, UNKNOWN);
    put(&mut raw, 6, UNKNOWN);
    put(&mut raw, 8, UNKNOWN);
    raw[80..86].fill(0);
    for i in 11..17 {
        put(&mut raw, i, 0);
    }
    let n = decode_nic(&raw, 39, 43).unwrap();
    assert_eq!(n.mac, None);
    assert_eq!(n.counters, None);
    let text = render_interface(&n);
    assert!(text.contains("no initialized interface"));
    assert!(text.contains("backend=e1000"));
    assert!(!text.contains("driver=e1000"));
    assert!(!text.contains("00:00:00:00:00:00"));
    let text = render_counters(&n);
    assert!(text.contains("unknown"));
    assert!(!text.contains("carrier=down"));
}
#[test]
fn disabled_driver_preserves_counters_without_inventing_carrier_down() {
    let mut raw = nic();
    put(&mut raw, 5, 1);
    put(&mut raw, 6, UNKNOWN);
    let n = decode_nic(&raw, 39, 43).unwrap();
    assert_eq!(n.disabled, Some(true));
    assert_eq!(n.carrier, None);
    assert_eq!(n.counters.unwrap().rx_frames, 7);
    let text = render_interface(&n);
    assert!(text.contains("driver-disabled=yes"));
    assert!(text.contains("carrier=unknown"));
    assert!(!text.contains("carrier=down"));
}
#[test]
fn real_zero_counters_remain_distinct_from_unavailable() {
    let mut raw = nic();
    for i in 11..17 {
        put(&mut raw, i, 0);
    }
    let n = decode_nic(&raw, 39, 43).unwrap();
    assert!(n.counters.is_some());
    assert_eq!(n.counters.unwrap().rx_frames, 0);
    let text = render_counters(&n);
    assert!(text.contains("selected"));
    assert!(text.contains("0"));
}
#[test]
fn unknown_optional_device_information_remains_unknown() {
    let mut raw = nic();
    put(&mut raw, 5, UNKNOWN);
    put(&mut raw, 6, UNKNOWN);
    let n = decode_nic(&raw, 39, 43).unwrap();
    assert_eq!(n.disabled, None);
    assert_eq!(n.carrier, None);
    assert_eq!(n.counters, None);
}
#[test]
fn malformed_schema_kind_flags_backend_and_pci_are_refused() {
    for (word, value) in [
        (0, 0),
        (1, 256),
        (3, 0),
        (3, 4),
        (4, 2),
        (5, 7),
        (6, 2),
        (8, 65536),
    ] {
        let mut raw = nic();
        put(&mut raw, word, value);
        assert!(decode_nic(&raw, 39, 43).is_err(), "word {word}");
    }
}
#[test]
fn device_interval_must_fit_actual_acquisition() {
    assert!(decode_nic(&nic(), 41, 43).is_err());
    assert!(decode_nic(&nic(), 39, 41).is_err());
    assert!(decode_nic(&nic(), 44, 43).is_err());
    let mut raw = nic();
    put(&mut raw, 2, 43);
    put(&mut raw, 9, 40);
    assert!(decode_nic(&raw, 39, 44).is_err());
}
#[test]
fn pci_candidate_is_not_an_admitted_interface() {
    let c = decode_candidate(&candidate(), 0, 39, 43).unwrap();
    assert_eq!(c.pci, 24);
    assert_eq!(c.vendor, 0x8086);
    assert!(!c.selected);
}
#[test]
fn malformed_pci_candidate_fields_and_echoed_cursor_are_refused() {
    for (word, value) in [
        (0, 0),
        (1, 512),
        (3, 1),
        (4, 65536),
        (5, 65536),
        (6, 65536),
        (7, 2),
        (8, 256),
    ] {
        let mut raw = candidate();
        put(&mut raw, word, value);
        assert!(decode_candidate(&raw, 0, 39, 43).is_err(), "word {word}");
    }
}
#[test]
fn supported_forms_and_help_are_explicit() {
    for a in [vec![], args(&["-a"])] {
        assert_eq!(parse_args(Tool::Ifconfig, &a), Ok(Action::Inspect));
    }
    for a in [
        vec![],
        args(&["-n"]),
        args(&["-i"]),
        args(&["-in"]),
        args(&["-ni"]),
        args(&["-i", "-n"]),
        args(&["-n", "-i"]),
    ] {
        assert_eq!(parse_args(Tool::Netstat, &a), Ok(Action::Inspect));
    }
    for tool in [Tool::Ifconfig, Tool::Netstat] {
        assert_eq!(parse_args(tool, &args(&["--help"])), Ok(Action::Help));
    }
}
#[test]
fn unsupported_and_mutating_forms_never_select_inspection() {
    for a in [
        args(&["selected", "down"]),
        args(&["10.0.2.3"]),
        args(&["-r"]),
        args(&["-a", "-a"]),
    ] {
        assert!(parse_args(Tool::Ifconfig, &a).is_err());
    }
    for a in [
        args(&["-nn"]),
        args(&["-r"]),
        args(&["-a"]),
        args(&["-i", "selected"]),
    ] {
        assert!(parse_args(Tool::Netstat, &a).is_err());
    }
}
