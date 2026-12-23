//! Internal views shared by the read-only network commands; no device authority.
#![allow(dead_code)] // Each executable uses a different subset of this shared view.
use std::fmt::Write;
const UNKNOWN: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tool {
    Ifconfig,
    Netstat,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Inspect,
    Help,
}
pub fn parse_args(tool: Tool, args: &[String]) -> Result<Action, &'static str> {
    if args.len() == 1 && args[0] == "--help" {
        return Ok(Action::Help);
    }
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match (tool, words.as_slice()) {
        (Tool::Ifconfig, [] | ["-a"]) => Ok(Action::Inspect),
        (Tool::Netstat, [] | ["-n"] | ["-i"] | ["-in"] | ["-ni"] | ["-i", "-n"] | ["-n", "-i"]) => {
            Ok(Action::Inspect)
        }
        (Tool::Netstat, _) => Err("unsupported option. Only interface counters are available"),
        _ => Err(
            "unsupported form; these commands inspect only; use config(8) for supported changes",
        ),
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counters {
    pub rx_frames: u64,
    pub rx_refused: u64,
    pub rx_missed: u64,
    pub tx_frames: u64,
    pub tx_refused: u64,
    pub tx_errors: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Nic {
    pub backend: &'static str,
    pub initialized: bool,
    pub disabled: Option<bool>,
    pub carrier: Option<bool>,
    pub pci: Option<u16>,
    pub mac: Option<[u8; 6]>,
    pub counters: Option<Counters>,
    pub start: u64,
    pub end: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub pci: u16,
    pub vendor: u16,
    pub device: u16,
    pub revision: u8,
    pub selected: bool,
    pub ticks: u64,
}
fn word(raw: &[u8; 256], index: usize) -> u64 {
    u64::from_le_bytes(
        raw[index * 8..index * 8 + 8]
            .try_into()
            .expect("fixed frame"),
    )
}
fn optional_flag(value: u64) -> Result<Option<bool>, &'static str> {
    match value {
        0 => Ok(Some(false)),
        1 => Ok(Some(true)),
        UNKNOWN => Ok(None),
        _ => Err("invalid flag"),
    }
}
fn interval(start: u64, end: u64, before: u64, after: u64) -> Result<(), &'static str> {
    if before > after || start < before || start > end || end > after {
        Err("invalid sample interval")
    } else {
        Ok(())
    }
}
pub fn decode_nic(raw: &[u8; 256], before: u64, after: u64) -> Result<Nic, &'static str> {
    if word(raw, 0) != 1 || word(raw, 1) != 2 {
        return Err("unsupported NIC record");
    }
    let backend = match word(raw, 3) {
        1 => "e1000",
        2 => "i219",
        3 => "rtl8125",
        _ => return Err("unknown backend tag"),
    };
    let initialized = match word(raw, 4) {
        0 => false,
        1 => true,
        _ => return Err("invalid initialization flag"),
    };
    let disabled = optional_flag(word(raw, 5))?;
    let carrier = optional_flag(word(raw, 6))?;
    let pci = match word(raw, 8) {
        UNKNOWN => None,
        n if n <= u16::MAX as u64 => Some(n as u16),
        _ => return Err("invalid PCI address"),
    };
    let start = word(raw, 2);
    let end = word(raw, 9);
    interval(start, end, before, after)?;
    let mac = if initialized && pci.is_some() {
        Some(raw[80..86].try_into().expect("six MAC octets"))
    } else {
        None
    };
    // The availability gate comes from info Some, not from counter magnitude.
    let counters = disabled.map(|_| Counters {
        rx_frames: word(raw, 11),
        rx_refused: word(raw, 12),
        rx_missed: word(raw, 13),
        tx_frames: word(raw, 14),
        tx_refused: word(raw, 15),
        tx_errors: word(raw, 16),
    });
    Ok(Nic {
        backend,
        initialized,
        disabled,
        carrier,
        pci,
        mac,
        counters,
        start,
        end,
    })
}
pub fn decode_candidate(
    raw: &[u8; 256],
    index: usize,
    before: u64,
    after: u64,
) -> Result<Candidate, &'static str> {
    if word(raw, 0) != 1 || word(raw, 1) != 3 || index >= 256 || word(raw, 3) != index as u64 {
        return Err("unsupported PCI candidate record");
    }
    let ticks = word(raw, 2);
    interval(ticks, ticks, before, after)?;
    if word(raw, 4) > u16::MAX as u64
        || word(raw, 5) > u16::MAX as u64
        || word(raw, 6) > u16::MAX as u64
        || word(raw, 8) > u8::MAX as u64
    {
        return Err("invalid PCI candidate fields");
    }
    let selected = match word(raw, 7) {
        0 => false,
        1 => true,
        _ => return Err("invalid selection flag"),
    };
    Ok(Candidate {
        pci: word(raw, 4) as u16,
        vendor: word(raw, 5) as u16,
        device: word(raw, 6) as u16,
        revision: word(raw, 8) as u8,
        selected,
        ticks,
    })
}
pub fn bdf(pci: Option<u16>) -> String {
    pci.map_or_else(
        || "unknown".into(),
        |n| format!("{:02x}:{:02x}.{}", n >> 8, (n >> 3) & 31, n & 7),
    )
}
fn flag<'a>(value: Option<bool>, yes: &'a str, no: &'a str) -> &'a str {
    match value {
        Some(true) => yes,
        Some(false) => no,
        None => "unknown",
    }
}
pub fn render_interface(n: &Nic) -> String {
    let mut out = String::new();
    if n.initialized {
        writeln!(
            out,
            "selected: driver={} pci={} initialized=yes",
            n.backend,
            bdf(n.pci)
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "selected: no initialized interface (reported backend={} pci={})",
            n.backend,
            bdf(n.pci)
        )
        .unwrap();
    }
    writeln!(
        out,
        "    carrier={} driver-disabled={} administrative=unknown",
        flag(n.carrier, "up", "down"),
        flag(n.disabled, "yes", "no")
    )
    .unwrap();
    match n.mac {
        Some(m) => writeln!(
            out,
            "    ether={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
        .unwrap(),
        None => writeln!(out, "    ether=unknown (no selected initialized identity)").unwrap(),
    }
    writeln!(
        out,
        "    MTU=unknown speed=unknown duplex=unknown jack=unknown policy=unknown"
    )
    .unwrap();
    match n.counters {
        Some(c) => {
            writeln!(
                out,
                "    rx frames={} refused={} missed={}",
                c.rx_frames, c.rx_refused, c.rx_missed
            )
            .unwrap();
            writeln!(
                out,
                "    tx frames={} refused={} errors={}",
                c.tx_frames, c.tx_refused, c.tx_errors
            )
            .unwrap();
        }
        None => writeln!(
            out,
            "    rx/tx counters=unknown (device report unavailable)"
        )
        .unwrap(),
    }
    writeln!(
        out,
        "    device sample ticks={}..{} (fresh query)",
        n.start, n.end
    )
    .unwrap();
    out.push_str(
        "    selected is the current selection role, not a stable physical interface name.\n",
    );
    out
}
pub fn render_counters(n: &Nic) -> String {
    let mut out = String::from(
        "Name      Init Carrier  RX-frames RX-refused RX-missed TX-frames TX-refused TX-errors\n",
    );
    let mut cols = Vec::new();
    match n.counters {
        Some(c) => cols.extend(
            [
                c.rx_frames,
                c.rx_refused,
                c.rx_missed,
                c.tx_frames,
                c.tx_refused,
                c.tx_errors,
            ]
            .into_iter()
            .map(|v| v.to_string()),
        ),
        None => cols.extend((0..6).map(|_| "unknown".to_string())),
    }
    writeln!(
        out,
        "selected  {} {} {}",
        if n.initialized { "yes" } else { "no" },
        flag(n.carrier, "up", "down"),
        cols.join(" ")
    )
    .unwrap();
    writeln!(
        out,
        "device sample ticks={}..{} pci={} driver-disabled={}",
        n.start,
        n.end,
        bdf(n.pci),
        flag(n.disabled, "yes", "no")
    )
    .unwrap();
    if n.initialized {
        writeln!(out, "driver={}", n.backend).unwrap();
    } else {
        writeln!(
            out,
            "no initialized interface; reported backend={}",
            n.backend
        )
        .unwrap();
    }
    if let Some(m) = n.mac {
        writeln!(
            out,
            "ether={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
        .unwrap();
    } else {
        out.push_str("ether=unknown\n");
    }
    out.push_str("Frame counters are reported driver totals, not IP packet, rate or socket statistics.\nselected is the current selection role; unknown counters are not zeros.\n");
    out
}
pub fn render_candidate(c: &Candidate) -> String {
    format!(
        "    {} {:04x}:{:04x} rev={:02x} {}; sample tick={}\n",
        bdf(Some(c.pci)),
        c.vendor,
        c.device,
        c.revision,
        if c.selected {
            "selected identity"
        } else {
            "inactive; admission/operability unknown"
        },
        c.ticks
    )
}
pub fn hex_boot(boot: [u8; 16]) -> [u8; 32] {
    let mut hex = [0; 32];
    for (i, b) in boot.into_iter().enumerate() {
        hex[2 * i] = b"0123456789abcdef"[(b >> 4) as usize];
        hex[2 * i + 1] = b"0123456789abcdef"[(b & 15) as usize];
    }
    hex
}
pub fn dotted(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}
