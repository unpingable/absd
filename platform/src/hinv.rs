//! Partial inventory presentation and bounded retained-record interpretation.
//! Adds no caller device-control/probe operation or topology census.
//! Boot text never establishes current device state.
use absd_runtime::kernel_log;
use std::time::{Duration, Instant};

pub const USAGE: &str =
    "usage: hinv [-v] [-c cpu|memory|bus|controller|disk|display]\n       hinv -h|--help\n";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    Cpu,
    Memory,
    Bus,
    Controller,
    Disk,
    Display,
}
pub const CLASSES: [Class; 6] = [
    Class::Cpu,
    Class::Memory,
    Class::Bus,
    Class::Controller,
    Class::Disk,
    Class::Display,
];
impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Bus => "bus",
            Self::Controller => "controller",
            Self::Disk => "disk",
            Self::Display => "display",
        }
    }
}
#[derive(Debug, Default)]
pub struct Options {
    pub verbose: bool,
    pub class: Option<Class>,
    pub help: bool,
}
impl Options {
    pub fn parse(args: &[String]) -> Result<Self, ()> {
        if args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help") {
            return Ok(Self {
                help: true,
                ..Self::default()
            });
        }
        let mut result = Self::default();
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "-v" if !result.verbose => result.verbose = true,
                "-c" if result.class.is_none() => {
                    i += 1;
                    result.class = Some(
                        *CLASSES
                            .iter()
                            .find(|c| args.get(i).is_some_and(|s| s == c.name()))
                            .ok_or(())?,
                    );
                }
                _ => return Err(()),
            }
            i += 1;
        }
        Ok(result)
    }
    pub fn wants(&self, c: Class) -> bool {
        self.class.is_none_or(|s| s == c)
    }
    pub fn history(&self) -> bool {
        [Class::Controller, Class::Disk, Class::Display]
            .iter()
            .any(|&c| self.wants(c))
    }
}
pub struct Fact {
    pub class: Class,
    pub text: String,
    pub detail: String,
}
fn fact(class: Class, text: String, detail: String) -> Fact {
    Fact {
        class,
        text,
        detail,
    }
}
pub fn safe_text(bytes: &[u8]) -> String {
    let mut s = String::new();
    for &b in bytes {
        if (32..=126).contains(&b) {
            s.push(b as char)
        } else {
            s.push_str(&format!("\\x{b:02x}"));
        }
    }
    s
}
pub fn reason(code: i64) -> String {
    match code {
        -1 | -13 => "unavailable: inspection not authorized".into(),
        -38 => "unavailable: inspection unsupported by kernel or executing CPU".into(),
        -11 => "unavailable: inspection busy".into(),
        -22 => "unavailable: unsupported or malformed observation record".into(),
        n => format!("unavailable: inspection refused (code {n})"),
    }
}
pub struct Cpu {
    pub vendor: String,
    pub brand: String,
    pub family: u32,
    pub model: u32,
    pub stepping: u32,
    pub features: Vec<&'static str>,
    pub identity: bool,
}
pub fn cpu_from(mut leaf: impl FnMut(u32) -> [u32; 4]) -> Cpu {
    let max = leaf(0);
    let mut vendor = Vec::new();
    for n in [max[1], max[3], max[2]] {
        vendor.extend(n.to_le_bytes());
    }
    let id = if max[0] >= 1 { leaf(1) } else { [0; 4] };
    let base = (id[0] >> 8) & 15;
    let family = base + if base == 15 { (id[0] >> 20) & 255 } else { 0 };
    let model = ((id[0] >> 4) & 15)
        + if base == 6 || base == 15 {
            ((id[0] >> 16) & 15) << 4
        } else {
            0
        };
    let mut brand = Vec::new();
    if leaf(0x80000000)[0] >= 0x80000004 {
        for n in 0x80000002..=0x80000004 {
            for w in leaf(n) {
                brand.extend(w.to_le_bytes());
            }
        }
    }
    while brand.last().is_some_and(|b| *b == 0 || *b == b' ') {
        brand.pop();
    }
    let mut features = Vec::new();
    for (word, bit, name) in [
        (3, 26, "sse2"),
        (2, 0, "sse3"),
        (2, 9, "ssse3"),
        (2, 19, "sse4.1"),
        (2, 20, "sse4.2"),
        (2, 28, "avx"),
    ] {
        if id[word] & (1 << bit) != 0 {
            features.push(name);
        }
    }
    Cpu {
        vendor: safe_text(&vendor),
        brand: safe_text(&brand),
        family,
        model,
        stepping: id[0] & 15,
        features,
        identity: max[0] >= 1,
    }
}
impl Cpu {
    pub fn fact(&self) -> Fact {
        fact(
            Class::Cpu,
            format!(
                "executing CPU: {}{}",
                self.vendor,
                if self.brand.is_empty() {
                    String::new()
                } else {
                    format!("; {}", self.brand)
                }
            ),
            if self.identity {
                format!(
                    "CPUID family {} model {} stepping {}; hardware feature bits: {}; not an OS CPU count or feature-usability test",
                    self.family,
                    self.model,
                    self.stepping,
                    self.features.join(" ")
                )
            } else {
                "CPUID identity leaf unavailable; OS CPU enumeration unavailable".into()
            },
        )
    }
}
pub fn memory_fact(value: Result<absd_runtime::FrameStats, i64>) -> Fact {
    match value {
        Ok(m) if m.frame_bytes != 0 => fact(
            Class::Memory,
            format!(
                "allocator-managed {} bytes ({} bytes free); installed capacity unknown",
                (u128::from(m.free_frames) + u128::from(m.allocated_frames))
                    * u128::from(m.frame_bytes),
                u128::from(m.free_frames) * u128::from(m.frame_bytes)
            ),
            format!(
                "frame_stats: {} free + {} allocated frames of {} bytes{}; tracked allocator memory, not DIMM inventory",
                m.free_frames,
                m.allocated_frames,
                m.frame_bytes,
                m.allocation_limit
                    .map_or(String::new(), |n| format!("; allocation limit {n} frames"))
            ),
        ),
        Ok(_) => fact(
            Class::Memory,
            "unknown: malformed frame size; installed capacity unknown".into(),
            String::new(),
        ),
        Err(code) => fact(
            Class::Memory,
            format!("{}; installed capacity unknown", reason(code)),
            String::new(),
        ),
    }
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn pci(s: &str) -> bool {
    s.is_ascii()
        && s.len() == 7
        && s.as_bytes()[2] == b':'
        && s.as_bytes()[5] == b'.'
        && hex(&s[..2], 2)
        && hex(&s[3..5], 2)
        && u8::from_str_radix(&s[3..5], 16).is_ok_and(|n| n < 32)
        && matches!(s.as_bytes()[6], b'0'..=b'7')
}
fn fields<'a>(s: &'a str, keys: &[&str]) -> Option<Vec<&'a str>> {
    let v: Vec<_> = s.split(' ').collect();
    if v.len() != keys.len() {
        return None;
    }
    v.into_iter()
        .zip(keys)
        .map(|(v, k)| v.strip_prefix(k))
        .collect()
}
/// Recognize only complete, pinned normal-boot producer formats, not arbitrary OK lines.
/// The NVMe record's optional containment fields on a contain boot (kernel
/// src/block.rs, nvme_contain::Containment::word) sit among the kernel's own
/// fields, before the device-supplied serial and model: `containment=vt-d
/// domain=N` or `containment=amd-vi domain=N` while a live domain holds the
/// function, `containment=not-live` or `containment=none` otherwise. Device
/// text cannot forge them; a malformed field refuses the record.
fn nvme_containment<'a>(extra: &[&'a str]) -> Option<Option<&'a str>> {
    match extra {
        [] => Some(None),
        [word] => {
            let word = word.strip_prefix("containment=")?;
            ["not-live", "none"].contains(&word).then_some(Some(word))
        }
        [word, domain] => {
            let word = word.strip_prefix("containment=")?;
            let domain = domain.strip_prefix("domain=")?;
            (["vt-d", "amd-vi"].contains(&word)
                && !domain.is_empty()
                && domain.bytes().all(|b| b.is_ascii_digit())
                && domain.parse::<u16>().is_ok())
            .then_some(Some(word))
        }
        _ => None,
    }
}

pub fn boot_fact(source: &[u8], bytes: &[u8]) -> Option<Fact> {
    let line = std::str::from_utf8(bytes).ok()?;
    if source == b"BLOCK"
        && let Some(tail) = line.strip_prefix("BLOCK BACKEND ")
    {
        let p: Vec<_> = tail.split(' ').collect();
        if p.len() == 2
            && ["nvme", "ahci", "ata", "ram", "virtio"].contains(&p[0])
            && ["access=read-only", "access=read-write"].contains(&p[1])
        {
            return Some(fact(
                Class::Disk,
                format!(
                    "selected {} backend, {} (boot observation; current state unknown)",
                    p[0], p[1]
                ),
                "selected backend only; other disks, capacity and current operability unknown"
                    .into(),
            ));
        }
    }
    for (tag, keys) in [
        (
            "NVME",
            vec!["pci=", "vendor=", "device=", "version=", "vwc="],
        ),
        ("AHCI", vec!["pci=", "vendor=", "device=", "port="]),
    ] {
        if source != tag.as_bytes() {
            continue;
        }
        let rest = line.strip_prefix(&format!("{tag} CONTROLLER "))?;
        let (head, identity) = rest.split_once(" serial=")?;
        let (serial, model) = identity.split_once(" model=")?;
        if serial.len() > 20 || model.len() > 40 || model.contains(" model=") {
            return None;
        }
        let words: Vec<_> = head.split(' ').collect();
        let (head, extra) = words.split_at(keys.len().min(words.len()));
        let containment = if tag == "NVME" {
            nvme_containment(extra)?
        } else if extra.is_empty() {
            None
        } else {
            return None;
        };
        let head = head.join(" ");
        let p = fields(&head, &keys)?;
        if !pci(p[0]) || !hex(p[1], 4) || !hex(p[2], 4) {
            return None;
        }
        if tag == "NVME" {
            if !hex(p[3], 8) || !["0", "1"].contains(&p[4]) {
                return None;
            }
        } else if !p[3].parse::<u8>().is_ok_and(|n| n < 32) {
            return None;
        }
        return Some(fact(
            Class::Controller,
            format!(
                "{tag} at PCI {} {}:{}; model \"{}\"{} (boot observation; current state unknown)",
                p[0],
                p[1],
                p[2],
                safe_text(model.as_bytes()),
                containment
                    .map(|word| format!("; DMA containment {word}"))
                    .unwrap_or_default()
            ),
            "normal-boot selected controller record; initialization is not current operability"
                .into(),
        ));
    }
    if source == b"FRAMEBUFFER" {
        let tail = line.strip_prefix("FRAMEBUFFER CONSOLE OK ")?;
        let p = fields(
            tail,
            &[
                "width=",
                "height=",
                "pitch=",
                "bpp=",
                "rgb=",
                "columns=",
                "rows=",
                "scale=",
                "probe_row=",
                "cells=",
                "address=",
            ],
        )?;
        for i in [0, 1, 2, 3, 5, 6, 7, 8, 9] {
            p[i].parse::<u32>().ok()?;
        }
        if p[0] == "0" || p[1] == "0" || p[2] == "0" || !["8", "16", "24", "32"].contains(&p[3]) {
            return None;
        }
        let rgb: Vec<_> = p[4].split(',').collect();
        if rgb.len() != 3
            || rgb.iter().any(|c| {
                c.split_once(':')
                    .is_none_or(|(a, b)| a.parse::<u8>().is_err() || b.parse::<u8>().is_err())
            })
            || !hex(p[10].strip_prefix("0x").unwrap_or(p[10]), 16)
        {
            return None;
        }
        return Some(fact(Class::Display,format!("framebuffer {}x{}, {} bpp (boot observation; current state unknown)",p[0],p[1],p[3]),"boot console readback record; GPU/monitor identity, current display access and operation unknown".into()));
    }
    None
}
#[derive(Default)]
pub struct History {
    pub facts: Vec<Fact>,
    pub notices: Vec<String>,
    pub unavailable: Option<String>,
}
pub fn history(
    mut read: impl FnMut(&mut kernel_log::Cursor) -> Result<kernel_log::Read, i64>,
) -> History {
    let mut h = History::default();
    let mut cursor = kernel_log::Cursor::new();
    let mut end = None;
    let start = Instant::now();
    let mut dropped = 0;
    let mut busy = false;
    let mut records = 0;
    for _ in 0..320 {
        if start.elapsed() > Duration::from_millis(250) {
            h.notices
                .push("snapshot incomplete: time budget reached".into());
            return h;
        }
        let r = match read(&mut cursor) {
            Ok(r) => r,
            Err(-11) => {
                if !busy {
                    h.notices
                        .push("inspection busy; finite snapshot retries".into());
                    busy = true;
                }
                continue;
            }
            Err(e) => {
                h.unavailable = Some(reason(e));
                return h;
            }
        };
        let limit = *end.get_or_insert(r.end);
        if r.oldest > 1
            && !h
                .notices
                .iter()
                .any(|s| s.contains("earlier records overwritten"))
        {
            h.notices.push(format!(
                "earlier records overwritten; retained oldest={}",
                r.oldest
            ));
        }
        if r.lost > 0 {
            h.notices.push(format!(
                "{} overwritten records lost during snapshot",
                r.lost
            ));
        }
        if r.producer_dropped != dropped {
            dropped = r.producer_dropped;
            h.notices.push(format!("producer drops={dropped}"));
        }
        if let Some(record) = r.record {
            if record.sequence >= limit {
                return h;
            }
            records += 1;
            if record.flags
                & (kernel_log::TRUNCATED
                    | kernel_log::PARTIAL
                    | kernel_log::LOSS
                    | kernel_log::EMERGENCY)
                != 0
            {
                h.notices.push(format!(
                    "damaged/truncated/partial/emergency record {} excluded",
                    record.sequence
                ));
            } else if let Some(mut f) = boot_fact(record.source(), record.text()) {
                f.detail.push_str(&format!(
                    "; retained kernel sequence {} ticks {}",
                    record.sequence,
                    record.ticks.map_or("unknown".into(), |n| n.to_string())
                ));
                h.facts.push(f);
            }
        } else if r.next < limit {
            h.notices
                .push("snapshot incomplete: record unavailable before fixed end".into());
            return h;
        }
        if r.next >= limit {
            return h;
        }
        if records >= 256 {
            h.notices
                .push("snapshot incomplete: 256-record budget reached".into());
            return h;
        }
    }
    h.notices
        .push("snapshot incomplete: 320-attempt budget reached".into());
    h
}
#[derive(Default)]
pub struct Report {
    pub facts: Vec<Fact>,
    pub history: Option<History>,
    pub boot: String,
}
impl Report {
    pub fn render(&self, o: &Options) -> String {
        let mut out = "Hardware: partial inventory, normal boot\n".to_string();
        if o.verbose {
            out.push_str(&format!("boot: {}; identities are scoped to this boot; retained observations are historical\n",self.boot));
        }
        let mut unavailable_reported = false;
        for c in CLASSES {
            if !o.wants(c) {
                continue;
            }
            let mut shown = false;
            for f in self
                .facts
                .iter()
                .chain(self.history.iter().flat_map(|h| h.facts.iter()))
                .filter(|f| f.class == c)
            {
                shown = true;
                out.push_str(&format!("{}: {}\n", c.name(), f.text));
                if o.verbose && !f.detail.is_empty() {
                    out.push_str(&format!("  {}\n", f.detail));
                }
            }
            if !shown {
                let why = if c == Class::Bus {
                    "full enumeration unavailable in normal boot".to_string()
                } else {
                    match self.history.as_ref().and_then(|h| h.unavailable.as_ref()) {
                        Some(why) => {
                            unavailable_reported = true;
                            why.clone()
                        }
                        None => "no matching complete boot record retained".into(),
                    }
                };
                out.push_str(&format!("{}: unknown ({why})\n", c.name()));
            }
        }
        if let Some(h) = &self.history {
            if !unavailable_reported && let Some(why) = &h.unavailable {
                out.push_str(&format!("boot records: {why}\n"));
            }
            for n in &h.notices {
                out.push_str(&format!("boot records: {n}\n"));
            }
        }
        if o.class.is_none() {
            out.push_str("Network observations: see interfaces(1).\n");
        }
        out
    }
}
