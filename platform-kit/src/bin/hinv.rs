#![feature(restricted_std)]
//! Partial inventory using existing observation policy; no new caller control.
#[path = "../hinv.rs"]
mod inventory;
#[cfg(not(target_arch = "x86_64"))]
use inventory::Fact;
use inventory::{Class, Options, Report};
use std::io::Write;
fn write(text: &str) -> i32 {
    if std::io::stdout().lock().write_all(text.as_bytes()).is_ok() {
        0
    } else {
        1
    }
}
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let options = match Options::parse(&args) {
        Ok(o) => o,
        Err(()) => {
            eprint!("{}", inventory::USAGE);
            std::process::exit(2)
        }
    };
    if options.help {
        std::process::exit(write(inventory::USAGE));
    }
    absd_runtime::link_anchor();
    let mut report = Report::default();
    if options.verbose {
        report.boot = match absd_runtime::boot_id() {
            Ok(id) => id.iter().map(|b| format!("{b:02x}")).collect(),
            Err(e) => inventory::reason(e),
        };
    }
    if options.wants(Class::Cpu) {
        #[cfg(target_arch = "x86_64")]
        {
            #[allow(unused_unsafe)]
            let cpu = inventory::cpu_from(|leaf| {
                let r = unsafe { std::arch::x86_64::__cpuid(leaf) };
                [r.eax, r.ebx, r.ecx, r.edx]
            });
            report.facts.push(cpu.fact());
        }
        #[cfg(not(target_arch = "x86_64"))]
        report.facts.push(Fact {
            class: Class::Cpu,
            text: "executing CPU identity unavailable: unsupported architecture".into(),
            detail: String::new(),
        });
    }
    if options.wants(Class::Memory) {
        report
            .facts
            .push(inventory::memory_fact(absd_runtime::frame_stats()));
    }
    if options.history() {
        report.history = Some(inventory::history(absd_runtime::kernel_log::read));
    }
    std::process::exit(write(&report.render(&options)));
}
