#![feature(restricted_std)]
//! One bounded native IPv6 reply after actual malformed and off-peer inputs.
use absd_net::{
    Config, FRAME_MAX, Link, LinkReading, NicLink,
    ipv6::{self, Service},
};
use absd_netstack::{AddressState, adapter::NativeStack};
#[path = "../ipv6_echo_guard.rs"]
mod guard;
use absd_netstack::wire6 as native_wire6;
use guard::{Error, Gate, Guard, LOCAL};
use std::{cell::RefCell, rc::Rc};
#[path = "../ipv6_echo_boundary.rs"]
mod boundary;
struct Observed<L> {
    inner: L,
    trace: Rc<RefCell<boundary::Trace>>,
}
impl<L: Link> Link for Observed<L> {
    fn mac(&self) -> [u8; 6] {
        self.inner.mac()
    }
    fn backend(&self) -> absd_net::NicBackend {
        self.inner.backend()
    }
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        self.inner.fill_entropy(bytes)
    }
    fn now_ms(&self) -> u64 {
        self.inner.now_ms()
    }
    fn pause(&self, ms: u64) {
        self.inner.pause(ms)
    }
    fn read(&self) -> Option<LinkReading> {
        self.inner.read()
    }
    fn receive(&mut self, frame: &mut [u8; FRAME_MAX], timeout: u64) -> Result<Option<usize>, i64> {
        let result = self.inner.receive(frame, timeout);
        if let Ok(Some(n)) = result {
            if n <= frame.len() {
                self.trace.borrow_mut().receive(&frame[..n]);
            }
        }
        result
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        let result = self.inner.send(frame);
        if result.is_ok() {
            self.trace.borrow_mut().send(frame);
        }
        result
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn run() -> Result<(), String> {
    let start = absd_runtime::boot_millis();
    absd_runtime::link_anchor();
    let link = NicLink::from_startup().map_err(|e| format!("NIC {e:?}"))?;
    let trace = Rc::new(RefCell::new(boundary::Trace::default()));
    let observed = Observed {
        inner: link,
        trace: trace.clone(),
    };
    let gate = Rc::new(RefCell::new(
        Gate::start(&observed, start).map_err(|e| format!("start {e:?}"))?,
    ));
    let guarded = Guard {
        inner: observed,
        gate: gate.clone(),
    };
    let mut stack =
        NativeStack::open_net(guarded, Config::qemu_user()).map_err(|e| format!("stack {e:?}"))?;
    stack
        .configure_ipv6(ipv6::Config {
            address: LOCAL,
            prefix_len: 64,
            scope: 1,
        })
        .map_err(|e| format!("config {e:?}"))?;
    let check = |stack: &NativeStack<Guard<Observed<NicLink>>>| {
        gate.borrow_mut()
            .check(&stack.link().inner)
            .map_err(|e| format!("owner {e:?}"))
    };
    loop {
        stack.poll();
        check(&stack)?;
        match stack.engine().ipv6_state() {
            Some(AddressState::Preferred) => break,
            Some(AddressState::Tentative) => stack.wait(1),
            state => return Err(format!("DAD {state:?}")),
        }
    }
    let stop = gate
        .borrow_mut()
        .activate()
        .map_err(|e| format!("activation {e:?}"))?;
    println!(
        "PING6 RESPONDER READY local=fd00:ab5d::15 peer=fd00:ab5d::2 scope=1 replies=1 max_icmp_bytes=1240 stop_ms={}",
        stop
    );
    // Trace receives before the one-shot filter and sends after NIC submission.
    // A wire-only sender receipt cannot replace these actual receive records.
    loop {
        stack.poll();
        check(&stack)?;
        if trace.borrow().invalid {
            return Err("negative input order/bound".into());
        }
        if { gate.borrow().effects() } != 0 || gate.borrow_mut().observe() != Err(Error::Again) {
            return Err("negative input consumed responder".into());
        }
        if trace.borrow().complete() {
            break;
        }
        stack.wait(1);
    }
    {
        let t = trace.borrow();
        let ns = t.warm_ns.as_ref().unwrap();
        let na = t.warm_na.as_ref().unwrap();
        println!(
            "PING6 RESPONDER WARM v=1 ns_rx={} na_tx={} na_after_rx={} ns={} na={}",
            ns.ordinal,
            na.ordinal,
            na.after_receive,
            hex(&ns.frame),
            hex(&na.frame)
        );
        for (name, r) in boundary::NAMES.iter().zip(&t.negative) {
            println!(
                "PING6 RESPONDER NEG v=1 case={} rx={} frame={} effects=0 observation=Again",
                name,
                r.ordinal,
                hex(&r.frame)
            );
        }
    }
    println!("PING6 RESPONDER NEG COMPLETE v=1 cases=4 effects=0 observation=Again sockets=0");
    let result = loop {
        stack.poll();
        check(&stack)?;
        match gate.borrow_mut().observe() {
            Ok(observation) => break observation,
            Err(Error::Again) => {}
            Err(e) => return Err(format!("observation {e:?}")),
        }
        stack.wait(1);
    };
    let spent = gate.borrow_mut().observe();
    if spent != Err(Error::Spent) || gate.borrow_mut().activate() != Err(Error::Exhausted) {
        return Err("one-shot method state".into());
    }
    gate.borrow_mut().retire();
    let stale = gate.borrow_mut().observe();
    if stale != Err(Error::Stale) || !stack.service_resources_idle() || gate.borrow().effects() != 1
    {
        return Err("terminal owner state".into());
    }
    println!("PING6 RESPONDER STATE v=1 observe=Spent activate=Exhausted retired=Stale sockets=0");
    println!(
        "PING6 RESPONDER PASS peer=fd00:ab5d::2 scope=1 identifier={} sequence={} icmp_bytes={} submitted_at_ms={} possible_effects=1 sockets=0 auth=none",
        result.identifier, result.sequence, result.icmp_bytes, result.submitted_at_ms
    );
    Ok(())
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("PING6 RESPONDER ERROR {error}");
            std::process::ExitCode::from(1)
        }
    }
}
