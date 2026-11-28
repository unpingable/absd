#!/usr/bin/env python3
"""diag-231 G8b: init never discards a refused service append.

Compiles init's actual `service_record` (extracted from user/src/bin/init.rs)
and the actual user/src/service_append.rs against a fake append and console,
checks that every init service append goes through `service_record`, and with
--mutants checks that each listed mutant fails. Host only; never launches a VM.
"""
import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def block(source, marker):
    start = source.index(marker)
    at = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[at] == '{') - (source[at] == '}')
        at += 1
    return source[start:at]


FIXTURE = r'''
#![allow(static_mut_refs, dead_code)]
use std::cell::RefCell;
use std::fmt::Write;
#[path = "MODULE"]
mod service_append;
thread_local! {
    static RESULT: RefCell<Result<(), i64>> = const { RefCell::new(Ok(())) };
    static APPENDED: RefCell<Vec<(u64, u64, u64, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    static CONSOLE: RefCell<String> = const { RefCell::new(String::new()) };
    static CONSOLE_FAILS: RefCell<bool> = const { RefCell::new(false) };
}
mod absd_user {
    pub mod kernel_log {
        pub fn append_service(_console: u64, pid: u64, service: u64, stream: u64, bytes: &[u8]) -> Result<(), i64> {
            crate::APPENDED.with(|a| a.borrow_mut().push((pid, service, stream, bytes.to_vec())));
            crate::RESULT.with(|r| *r.borrow())
        }
    }
}
#[derive(Clone, Copy)]
struct Console;
impl Console {
    fn raw(self) -> u64 { 7 }
    fn write_str(self, text: &str) -> Result<(), ()> {
        if CONSOLE_FAILS.with(|f| *f.borrow()) {
            return Err(());
        }
        CONSOLE.with(|c| c.borrow_mut().push_str(text));
        Ok(())
    }
}
struct LineBuffer(String);
impl LineBuffer {
    fn new() -> Self { Self(String::new()) }
    fn as_bytes(&self) -> &[u8] { self.0.as_bytes() }
}
impl Write for LineBuffer {
    fn write_str(&mut self, text: &str) -> std::fmt::Result { self.0.push_str(text); Ok(()) }
}
SERVICE_RECORD
fn record(service: u64, result: Result<(), i64>) -> String {
    RESULT.with(|r| *r.borrow_mut() = result);
    CONSOLE.with(|c| c.borrow_mut().clear());
    service_record(Console, 1, service, 3, b"event");
    CONSOLE.with(|c| c.borrow().clone())
}
fn main() {
    assert_eq!(record(4, Ok(())), "", "a written record says nothing");
    assert_eq!(APPENDED.with(|a| a.borrow()[0].clone()), (1, 4, 3, b"event".to_vec()));
    assert_eq!(record(4, Err(-22)), "init: service append refused service=4 code=-22\n");
    assert_eq!(record(4, Err(-22)), "", "each (service, code) once per boot");
    assert_eq!(record(4, Err(-11)), "init: service append refused service=4 code=-11\n");
    assert_eq!(record(1, Err(-22)), "init: service append refused service=1 code=-22\n", "every service, not only 4");
    assert_eq!(record(2, Ok(())), "");
    // A failed console write leaves the pair to report again, and is counted.
    CONSOLE_FAILS.with(|f| *f.borrow_mut() = true);
    assert_eq!(record(2, Err(-5)), "");
    assert_eq!(record(2, Err(-5)), "");
    assert_eq!(unsafe { SERVICE_APPEND_REFUSALS.failed_writes }, 2);
    CONSOLE_FAILS.with(|f| *f.borrow_mut() = false);
    assert_eq!(record(2, Err(-5)), "init: service append refused service=2 code=-5\n", "retried after a failed write");
    assert_eq!(record(2, Err(-5)), "", "then reported once");
    // Past the bounded table every refusal is still reported, never silent.
    for code in 1..=service_append::SLOTS as i64 {
        record(3, Err(-code));
    }
    for _ in 0..3 {
        assert_eq!(record(3, Err(-1000)), "init: service append refused service=3 code=-1000\n");
    }
    println!("SERVICE APPEND REFUSAL OK");
}
'''

HELPER = '''    if let Err(code) = absd_user::kernel_log::append_service(
        console.raw(),
        pid,
        service,
        stream,
        &text[..text.len().min(256)],
    ) {'''
MUTANTS = [
    ('discard-restored', 'user/src/bin/init.rs', HELPER,
     '    let _ = absd_user::kernel_log::append_service(console.raw(), pid, service, stream, &text[..text.len().min(256)]);\n    if let Err(code) = Ok::<(), i64>(()) {'),
    ('discard-renamed', 'user/src/bin/init.rs', HELPER,
     '    let _ignored = absd_user::kernel_log::append_service(console.raw(), pid, service, stream, &text[..text.len().min(256)]);\n    if let Err(code) = Ok::<(), i64>(()) {'),
    ('not-one-shot', 'user/src/service_append.rs',
     '        if self.seen[..self.len].contains(&(service, code)) {', '        if false && self.seen[..self.len].contains(&(service, code)) {'),
    ('silent-when-full', 'user/src/service_append.rs',
     '        if self.seen[..self.len].contains(&(service, code)) {', '        if self.len == SLOTS || self.seen[..self.len].contains(&(service, code)) {'),
    ('marked-before-write', 'user/src/bin/init.rs',
     '        if refusals.unreported(service, code, &mut line) {',
     '        if refusals.unreported(service, code, &mut line) {\n            refusals.reported(service, code);'),
    ('svcmgr-only', 'user/src/service_append.rs',
     '        if self.seen[..self.len].contains(&(service, code)) {', '        if service != 4 || self.seen[..self.len].contains(&(service, code)) {'),
    ('bypass-helper', 'user/src/bin/init.rs',
     '    service_record(console, server_pid, 2, 3, b"started");',
     '    let _ = absd_user::kernel_log::append_service(console.raw(), server_pid, 2, 3, b"started");'),
]


def structure(init):
    calls = len(re.findall(r'append_service\s*\(', init))
    helper = block(init, 'fn service_record(')
    if calls != 1 or 'append_service(' not in helper:
        sys.exit(f'STRUCTURE: {calls} append_service calls in init; every service append must go through service_record')
    if re.search(r'let\s+_\s*=\s*absd_user::kernel_log::append_service', init):
        sys.exit('STRUCTURE: a service append result is discarded')


def run(root, work):
    init = (root / 'user/src/bin/init.rs').read_text()
    structure(init)
    source = FIXTURE.replace('MODULE', str(root / 'user/src/service_append.rs'))
    source = source.replace('SERVICE_RECORD', block(init, 'fn service_record(') + '\n' +
                            'static mut SERVICE_APPEND_REFUSALS: service_append::Refusals = service_append::Refusals::new();')
    (work / 'fixture.rs').write_text(source)
    subprocess.run(['rustc', '--edition=2024', '-O', str(work / 'fixture.rs'), '-o', str(work / 'fixture')], check=True)
    out = subprocess.run([str(work / 'fixture')], check=True, stdout=subprocess.PIPE, text=True, timeout=60).stdout
    if 'SERVICE APPEND REFUSAL OK' not in out:
        sys.exit('fixture did not finish')
    print('PASS init service_record reports refused appends once per (service, code); all appends go through it')


def mutants():
    failed = False
    for name, path, old, new in MUTANTS:
        with tempfile.TemporaryDirectory(prefix='absd-g8b-mutant-') as temp:
            tree = Path(temp) / 'tree'
            for rel in ['user/src/bin/init.rs', 'user/src/service_append.rs']:
                (tree / rel).parent.mkdir(parents=True, exist_ok=True)
                (tree / rel).write_bytes((ROOT / rel).read_bytes())
            text = (tree / path).read_text()
            assert text.count(old) == 1, (name, text.count(old))
            (tree / path).write_text(text.replace(old, new))
            work = Path(temp) / 'work'
            work.mkdir()
            r = subprocess.run([sys.executable, '-I', __file__, '--root', str(tree), '--work', str(work)],
                               capture_output=True, text=True, timeout=300)
            red = r.returncode != 0
            failed |= not red
            lines = (r.stderr + r.stdout).splitlines()
            reason = next((l for l in lines if 'STRUCTURE' in l or 'panicked' in l or l.startswith('error')), '')
            detail = next((l for l in lines if l.strip().startswith(('left:', 'right:')) or 'once per' in l or 'never silent' in l or 'every service' in l), '')
            reason = (reason + ' ' + detail).strip()
            print(('RED ' if red else 'SURVIVED ') + name + (': ' + reason.strip()[:160] if reason else ''), flush=True)
    print('SERVICE APPEND MUTANTS ' + ('FAILED' if failed else 'OK'))
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--mutants', action='store_true')
    args = parser.parse_args()
    if args.mutants:
        sys.exit(mutants())
    if args.work is None:
        with tempfile.TemporaryDirectory(prefix='absd-g8b-') as temp:
            run(args.root, Path(temp))
    else:
        run(args.root, args.work)


if __name__ == '__main__':
    main()
