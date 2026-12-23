//! Existing Diagnostics and explicitly bounded optional FSD sampling.
#[path = "network_address.rs"]
mod address;
#[path = "network_inspect.rs"]
mod inspect;
#[path = "net_status_read.rs"]
mod read;
pub use inspect::Tool;
use std::{
    collections::BTreeSet,
    io::{self, Write},
};
const ADDRESS_TICKS: u64 = 1000;

struct NativeRpc;
impl address::Rpc for NativeRpc {
    fn now(&self) -> u64 {
        absd_runtime::ticks()
    }
    fn admit(&mut self, ticks: u64) -> Result<(), String> {
        absd_runtime::fsd::check_server_within(0, false, ticks)
            .map(|_| ())
            .map_err(|refusal| refusal.line())
    }
    fn request(&mut self, frame: Vec<u8>, ticks: u64) -> Result<(i64, Vec<u8>), i64> {
        // This non-spawning command exclusively owns its startup channel.
        absd_runtime::fsd::request_on_within(0, frame, ticks)
    }
}
fn emit(text: &str) -> Result<(), String> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|_| out.flush())
        .map_err(|e| format!("output unavailable: {e}"))
}
fn query_error(code: i64) -> String {
    if code == -38 {
        "device queries unsupported on this execution profile (UP/BSP required)".into()
    } else {
        format!("device query unavailable code={code}")
    }
}
fn snapshot() -> Result<(inspect::Nic, Option<[u8; 32]>), String> {
    let before = absd_runtime::ticks();
    let raw = absd_runtime::observation::read(256).map_err(query_error)?;
    let after = absd_runtime::ticks();
    let nic = inspect::decode_nic(&raw, before, after).map_err(str::to_string)?;
    let boot = absd_runtime::boot_id().ok().map(inspect::hex_boot);
    Ok((nic, boot))
}
fn boot_label(boot: Option<&[u8; 32]>) -> &str {
    boot.and_then(|v| std::str::from_utf8(v).ok())
        .unwrap_or("unknown")
}
fn candidates() -> Result<(), String> {
    emit("Ethernet controller observations (independent PCI reads):\n")?;
    let mut seen = BTreeSet::new();
    for index in 0..256 {
        let before = absd_runtime::ticks();
        let raw = match absd_runtime::observation::read(512 + index as u64) {
            Ok(raw) => raw,
            Err(-2) => {
                if index == 0 {
                    emit("    none observed\n")?;
                }
                return Ok(());
            }
            Err(code) => return Err(format!("PCI inventory incomplete: {}", query_error(code))),
        };
        let after = absd_runtime::ticks();
        let c = inspect::decode_candidate(&raw, index, before, after).map_err(str::to_string)?;
        if !seen.insert(c.pci) {
            return Err("PCI inventory changed during acquisition; repeated function".into());
        }
        emit(&inspect::render_candidate(&c))?;
    }
    emit("    256-query limit reached; inventory completeness unknown\n")
}
fn retained_address(boot: Option<&[u8; 32]>) -> Result<(), String> {
    let result = match boot {
        None => Err("boot_id_unavailable".to_string()),
        Some(_) if !absd_runtime::fsd::active() => Err("fsd_absent".to_string()),
        Some(boot) => address::acquire(&mut NativeRpc, boot, ADDRESS_TICKS),
    };
    match result {
        Ok(read::Retained { record, age }) => {
            use absd_fsd::net_status::Ipv4Source;
            let gateway = record
                .gateway
                .map_or_else(|| "none".into(), inspect::dotted);
            match record.ipv4_source {
                Ipv4Source::Requested => emit(&format!(
                    "retained inet={}/{} gateway={} (requested; installed state unknown)\n",
                    inspect::dotted(record.address),
                    record.prefix,
                    gateway,
                ))?,
                Ipv4Source::Engine | Ipv4Source::Dhcp => {
                    emit(&format!(
                        "retained {} inet={}/{} gateway={}\n",
                        if record.ipv4_source == Ipv4Source::Dhcp { "DHCP" } else { "effective" },
                        inspect::dotted(record.address),
                        record.prefix,
                        gateway,
                    ))?;
                    if let Some(network) = record.connected_network() {
                        emit(&format!(
                            "    IPv4 routes at sample: connected={}/{} default={}\n",
                            inspect::dotted(network),
                            record.prefix,
                            gateway,
                        ))?;
                    }
                }
                Ipv4Source::Unknown => emit("retained effective inet=unknown routes=unknown\n")?,
            }
            emit(&format!(
                "    source=/var/log/network-status origin={} boot={} recovery={}\n",
                match record.origin {
                    absd_fsd::net_status::Origin::Defaults => "defaults",
                    absd_fsd::net_status::Origin::File | absd_fsd::net_status::Origin::Dhcp(..) => "/etc/network.conf",
                },
                boot_label(boot),
                record.recovery
            ))?;
            emit(&format!(
                "    sample ticks={}..{} age={} ticks stale_after={} ticks\n",
                record.start,
                record.end,
                age,
                absd_fsd::net_status::MAX_AGE_TICKS
            ))?;
        }
        Err(reason) => emit(&format!("retained inet=unavailable ({reason})\n"))?,
    }
    emit(
        "The retained IPv4 sample and device query have separate timestamps. Current owner state and peer reachability are unverified.\n",
    )
}
fn run(tool: Tool) -> Result<(), String> {
    let (nic, boot) = snapshot()?;
    emit(&format!(
        "boot={} (device query and retained IPv4 are separate observations)\n",
        boot_label(boot.as_ref())
    ))?;
    match tool {
        Tool::Ifconfig => {
            emit(&inspect::render_interface(&nic))?;
            candidates()?;
            retained_address(boot.as_ref())
        }
        Tool::Netstat => emit(&inspect::render_counters(&nic)),
    }
}
pub fn entry(tool: Tool, args: &[String]) -> i32 {
    absd_runtime::link_anchor();
    let name = match tool {
        Tool::Ifconfig => "ifconfig",
        Tool::Netstat => "netstat",
    };
    let usage = match tool {
        Tool::Ifconfig => "usage: ifconfig [-a] | --help",
        Tool::Netstat => "usage: netstat [-i] [-n] | --help",
    };
    match inspect::parse_args(tool, args) {
        Err(reason) => {
            eprintln!("{name}: {reason}\n{usage}");
            2
        }
        Ok(inspect::Action::Help) => match emit(&format!(
            "{usage}\nRead-only observations; supported changes belong to config(8).\n"
        )) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("{name}: {error}");
                1
            }
        },
        Ok(inspect::Action::Inspect) => match run(tool) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("{name}: {error}");
                1
            }
        },
    }
}
