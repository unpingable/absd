#!/usr/bin/env python3
"""Run real kernel boot-record emission statements through hinv's parser."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def function(text, name):
    found = re.findall(r'^(?:pub )?fn ' + name + r'\([^\n]*\)[^\n]*\{\n.*?^}',
                       text, re.M | re.S)
    if len(found) != 1:
        raise ValueError(f'expected one producer helper {name}, found {len(found)}')
    return found[0]


def record(text, start, finish):
    if text.count(start) != 1:
        raise ValueError(f'expected one producer anchor {start!r}')
    tail = text.split(start, 1)[1]
    if finish not in tail:
        raise ValueError(f'missing producer end {finish!r}')
    return start + tail.split(finish, 1)[0] + finish


DRIFTS = {
    # Each changes the real producer and not the consumer; each must refuse.
    'vendor spelling': ('unrecognized emitted NVME',),
    'containment removed': ('NVME fact',),
    # Old format: the model grows past its bound, or the fact is wrong; either refuses.
    'containment after the model': ('NVME fact', 'unrecognized emitted NVME'),
}
CONTAINMENT = 'if let Some((word, domain)) = nvme_containment {'


def emitter(root, kernel, drift=None):
    block = (kernel / 'src/block.rs').read_text()
    main = (kernel / 'src/main.rs').read_text()
    serial = (kernel / 'src/serial.rs').read_text()
    nvme = record(block, 'serial::write("NVME CONTROLLER pci=");', 'serial::write("\\n");')
    ahci = record(block, 'serial::write("AHCI CONTROLLER pci=");', 'serial::write("\\n");')
    disk = record(main, 'serial_write(match block::backend() {', '" access=read-only\\n"\n            });')
    display = record(main, 'serial_write("FRAMEBUFFER CONSOLE OK width=");', 'serial_write("\\n");')
    if drift == 'vendor spelling':
        if nvme.count('" vendor="') != 1:
            raise ValueError('NVME drift control needs one vendor field')
        nvme = nvme.replace('" vendor="', '" vendor_id="')
    elif drift:
        start, end = nvme.find(CONTAINMENT), nvme.find('serial::write(" serial=");')
        if nvme.count(CONTAINMENT) != 1 or not 0 < start < end:
            raise ValueError('NVME drift control needs one containment block before the serial')
        moved, nvme = nvme[start:end], nvme[:start] + nvme[end:]
        if drift == 'containment after the model':
            final = nvme.rindex('serial::write("\\n");')
            nvme = nvme[:final] + moved + nvme[final:]
    helpers = '\n'.join(function(serial, name) for name in ('hex', 'hex_digits', 'decimal'))
    return r'''#![allow(dead_code)]
#[path=ROOT] mod inventory;
use inventory::{boot_fact, Class};
thread_local! { static OUT: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) }; }
mod serial {
    pub fn byte_out(value: u8) { super::OUT.with(|out| out.borrow_mut().push(value)); }
    pub fn write(text: &str) { for byte in text.bytes() { byte_out(byte); } }
    HELPERS
}
use serial::{write as serial_write, decimal as serial_decimal, hex as serial_hex};
FIELD
struct Pci { bus: u8, device: u8, function: u8 }
struct Identity { pci: Pci, vendor: u16, device: u16, version: u32, volatile_write_cache: bool, port: u8 }
thread_local! { static MODEL: std::cell::Cell<&'static [u8]> = const { std::cell::Cell::new(b"") }; }
impl Identity {
    fn serial(&self) -> &[u8] { b"D" }
    fn model(&self) -> &[u8] { MODEL.with(|m| m.get()) }
}
#[derive(Clone, Copy, PartialEq)] struct Channel { shift: u8, bits: u8 }
struct Geometry { width: u32, height: u32, pitch: u32, bytes_per_pixel: u32, red: Channel, green: Channel, blue: Channel }
struct Summary { columns: u32, rows: u32, scale: u32, address: u64 }
mod block {
    #[derive(Clone, Copy)] pub enum Backend { Nvme, Ahci, Ata, Ram, Virtio }
    thread_local! { pub static VALUE: std::cell::Cell<(Option<Backend>, bool)> = const { std::cell::Cell::new((None, false)) }; }
    pub fn backend() -> Option<Backend> { VALUE.with(|v| v.get().0) }
    pub fn writable() -> bool { VALUE.with(|v| v.get().1) }
}
fn check(source: &[u8], class: Class) {
    let bytes = OUT.with(|out| std::mem::take(&mut *out.borrow_mut()));
    let bytes = bytes.strip_suffix(b"\n").expect("producer newline");
    let fact = boot_fact(source, bytes).unwrap_or_else(|| panic!("unrecognized emitted {}: {}", String::from_utf8_lossy(source), String::from_utf8_lossy(bytes)));
    assert_eq!(fact.class, class);
}
// The emitted NVMe record must give back the device's model unchanged and
// exactly the kernel's containment fact, absent included.
fn check_nvme(model: &[u8], containment: Option<&str>) {
    let bytes = OUT.with(|out| std::mem::take(&mut *out.borrow_mut()));
    let bytes = bytes.strip_suffix(b"\n").expect("producer newline");
    let fact = boot_fact(b"NVME", bytes).unwrap_or_else(|| panic!("unrecognized emitted NVME: {}", String::from_utf8_lossy(bytes)));
    assert_eq!(fact.class, Class::Controller);
    let expected = format!("NVME at PCI 00:04.0 1b36:0010; model \"{}\"{} (boot observation", String::from_utf8_lossy(model),
                           containment.map(|word| format!("; DMA containment {word}")).unwrap_or_default());
    assert!(fact.text.starts_with(&expected), "NVME fact {:?} is not {expected:?}: {}", fact.text, String::from_utf8_lossy(bytes));
}
fn main() {
    let identity = Identity { pci: Pci {bus: 0, device: 4, function: 0}, vendor: 0x1b36, device: 0x10, version: 0x10400, volatile_write_cache: true, port: 3 };
    let function = &identity.pci;
    // The kernel works the containment word out before the record; the real
    // statements print it absent (no contain boot), contained with a domain,
    // and present without one.
    // A model spelling the containment fields is device text, never containment.
    for model in [b"Real producer statement fixture".as_slice(), b"Disk containment=vt-d domain=7", b"Disk containment=none"] {
        MODEL.with(|m| m.set(model));
        for nvme_containment in [None, Some(("vt-d", Some(3u16))), Some(("amd-vi", Some(0u16))), Some(("not-live", None)), Some(("none", None))] {
            NVME
            check_nvme(model, nvme_containment.map(|(word, _)| word));
        }
    }
    AHCI
    check(b"AHCI", Class::Controller);
    for backend in [Some(block::Backend::Nvme), Some(block::Backend::Ahci), Some(block::Backend::Ata), Some(block::Backend::Ram), Some(block::Backend::Virtio), None] {
        for writable in [false, true] {
            block::VALUE.with(|v| v.set((backend, writable)));
            DISK
            check(b"BLOCK", Class::Disk);
        }
    }
    let geometry = Geometry { width: 800, height: 600, pitch: 3200, bytes_per_pixel: 4, red: Channel {shift:16,bits:8}, green: Channel {shift:8,bits:8}, blue: Channel {shift:0,bits:8} };
    let summary = Summary {columns:100, rows:37, scale:1, address:0xfd000000};
    let start = (0,0); let cells = 20;
    DISPLAY
    check(b"FRAMEBUFFER", Class::Display);
}
'''.replace('ROOT', '"' + str(root / 'src/hinv.rs') + '"').replace('HELPERS', helpers).replace('FIELD', function(block, 'print_field')).replace('NVME\n', nvme + '\n').replace('AHCI\n', ahci + '\n').replace('DISK\n', disk + '\n').replace('DISPLAY\n', display + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    root, kernel = args.root.resolve(), args.kernel.resolve()
    with tempfile.TemporaryDirectory(prefix='hinv-producer-contract-') as directory:
        work = Path(directory)
        runtime = work / 'libabsd_runtime.rlib'
        subprocess.run(['rustc', '--edition=2024', '--crate-name', 'absd_runtime', '--crate-type=rlib',
                        str(root / 'tests/fixtures/hinv_runtime.rs'), '-o', str(runtime)], check=True)
        for drift in (None, *DRIFTS):
            source, binary = work / 'producer.rs', work / 'producer'
            source.write_text(emitter(root, kernel, drift))
            subprocess.run(['rustc', '--edition=2024', str(source), '--extern',
                            f'absd_runtime={runtime}', '-o', str(binary)], check=True)
            result = subprocess.run([str(binary)], capture_output=True, text=True)
            if not drift and result.returncode:
                raise SystemExit(result.stderr)
            if drift and (result.returncode == 0 or not any(m in result.stderr for m in DRIFTS[drift])):
                raise SystemExit(f'producer drift control {drift!r} failed to reject the changed NVME record')
    print(f'HINV KERNEL CONTRACT OK emitted=29 producer_drift_refused={len(DRIFTS)}')


if __name__ == '__main__':
    main()
