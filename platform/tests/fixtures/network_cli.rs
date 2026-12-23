// Kernel wire-record substitution only. Runtime CRT/FSD and CLI bodies are real.
pub mod observation {
    use std::cell::RefCell;
    thread_local! {static QUERIES:RefCell<Vec<u64>>=const { RefCell::new(Vec::new()) };}
    pub fn queries() -> Vec<u64> { QUERIES.with(|q|q.borrow().clone()) }
    pub fn read(query:u64)->Result<[u8;256],i64>{
        QUERIES.with(|q|q.borrow_mut().push(query));
        let mode=std::env::var("NIC_MODE").unwrap_or_default();
        if mode=="ap" {return Err(-38)}
        if mode=="error" {return Err(-5)}
        let mut raw=[0u8;256];
        let mut set=|i:usize,v:u64|raw[i*8..i*8+8].copy_from_slice(&v.to_le_bytes());
        if query==256 {
            let absent=mode=="absent";
            for (i,v) in [(0,1),(1,2),(2,crate::ticks()),(3,1),(4,if absent {0}else{1}),(5,if absent {u64::MAX}else if mode=="disabled"{1}else{0}),(6,if absent||mode=="disabled"{u64::MAX}else{1}),(8,if absent{u64::MAX}else{0x18}),(9,crate::ticks()),(11,12),(12,2),(13,3),(14,15),(15,4),(16,5)] {set(i,v)}
            if !absent {raw[80..86].copy_from_slice(&[2,3,4,5,6,7])}
            Ok(raw)
        } else if query==512 && mode!="absent" {
            for (i,v) in [(0,1),(1,3),(2,crate::ticks()),(3,0),(4,0x18),(5,0x8086),(6,0x100e),(7,1),(8,2)] {set(i,v)}
            Ok(raw)
        }else{Err(-2)}
    }
}
fn seed_network(fs:&mut Fs<Disk>){
    use absd_fsd::{net_status::{Record,Origin,Carrier,Listener},recovery};
    let boot=*b"01010101010101010101010101010101";
    let mut record=Record {boot,recovery:7,start:50,end:60,ipv4_source:absd_fsd::net_status::Ipv4Source::Requested,address:[10,0,2,15],prefix:24,gateway:Some([10,0,2,2]),carrier:Carrier::Up,disabled:Some(false),origin:Origin::File,listener:Listener::Listening,port:22,appnet:None};
    match std::env::var("SAMPLE_MODE").as_deref() {
        Ok("effective") => record.ipv4_source=absd_fsd::net_status::Ipv4Source::Engine,
        Ok("no-gateway") => {
            record.ipv4_source=absd_fsd::net_status::Ipv4Source::Engine;
            record.gateway=None;
        }
        Ok("unknown-carrier") => {
            record.ipv4_source=absd_fsd::net_status::Ipv4Source::Engine;
            record.carrier=Carrier::Unknown;
            record.disabled=None;
        }
        Ok("unknown") => {
            record.ipv4_source=absd_fsd::net_status::Ipv4Source::Unknown;
            record.address=[0;4];record.prefix=0;record.gateway=None;
        }
        _ => {}
    }
    if std::env::var("SAMPLE_MODE").as_deref()==Ok("wrongboot"){record.boot=*b"02020202020202020202020202020202";}
    let mut ledger=recovery::format_ledger(&recovery::Ledger {seq:7,boot,streak:0});ledger.resize(recovery::LEDGER_BYTES,0);
    let fixture_log = if std::env::var("EXEC_NAME").as_deref() == Ok("/bin/net-status") {
        match std::env::var("SAMPLE_MODE").as_deref() {
            Ok("bound" | "bound-host-route" | "bound-no-listener" | "renewal-due" | "deadline-passed") => {
                if std::env::var("SAMPLE_MODE").as_deref() == Ok("bound-host-route") {
                    record.prefix = 32;
                    record.gateway = Some([192, 0, 2, 1]);
                }
                let (renew, expiry) = match std::env::var("SAMPLE_MODE").as_deref() {
                    Ok("renewal-due") => (100, 320_100),
                    Ok("deadline-passed") => (80, 100),
                    _ => (200_100, 320_100),
                };
                if std::env::var("SAMPLE_MODE").as_deref() == Ok("bound-no-listener") {
                    record.listener = Listener::Fault;
                }
                record.origin = Origin::Dhcp(absd_fsd::net_status::Dhcp::BoundWithRenewal(renew), expiry);
                record.ipv4_source = absd_fsd::net_status::Ipv4Source::Engine;
            }
            Ok("renewing") => {
                record.origin = Origin::Dhcp(absd_fsd::net_status::Dhcp::Renewing, 120000);
                record.ipv4_source = absd_fsd::net_status::Ipv4Source::Engine;
            }
            Ok("expired" | "short") => {
                use absd_fsd::net_status::Dhcp;
                let phase = if std::env::var("SAMPLE_MODE").as_deref() == Ok("short") {
                    Dhcp::TooShort(59)
                } else {
                    Dhcp::Expired
                };
                record.origin = Origin::Dhcp(phase, 0);
                record.ipv4_source = absd_fsd::net_status::Ipv4Source::Unknown;
                record.address = [0;4];
                record.gateway = None;
                record.prefix = 0;
                record.listener = Listener::Fault;
            }
            _ => record.origin = Origin::Defaults,
        }
        Some(std::path::PathBuf::from(std::env::var_os("NET_STATUS_FIXTURE_DIR").unwrap()))
    } else {
        None
    };
    for(path,data)in [(recovery::PROJECTION.as_bytes(),ledger.as_slice()),(absd_fsd::net_status::PATH.as_bytes(),record.encode().unwrap().as_slice())]{
        if let Some(dir) = &fixture_log {
            let name = std::path::Path::new(std::str::from_utf8(path).unwrap()).file_name().unwrap();
            std::fs::write(dir.join(name), data).unwrap();
        }
        let h=fs.open(path,OpenFlags{write:true,create:true,..Default::default()}).unwrap();fs.write_at(h,0,data).unwrap();fs.close(h).unwrap();
    }
}
mod ifconfig_main;
mod netstat_main;
mod net_status_main;
fn main(){
    let name=std::env::var("EXEC_NAME").unwrap();
    if std::env::var("SERVER_MODE").as_deref()==Ok("missing"){fsd::install(&[])}else{fsd::install(&[(1,2)])}
    actual_crt(name.as_bytes());
    match name.as_str() {
        "/bin/ifconfig" => ifconfig_main::invoke(),
        "/bin/net-status" => net_status_main::invoke(),
        _ => netstat_main::invoke(),
    }
}

// The host shim has no ABSD foreground channel. Opt in to a terminal
// observation for the compact presentation check only.
pub mod foreground {
    pub struct Provenance { pub stdout_terminal: bool }
    pub fn provenance() -> Result<Option<Provenance>, ()> {
        Ok(Some(Provenance { stdout_terminal: std::env::var_os("TTY_SAMPLE").is_some() }))
    }
}
