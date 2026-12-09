#!/usr/bin/env python3
"""Actual serial routing body with host byte sink, including managed mode."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    serial = (ROOT / 'src/serial.rs').read_text()
    glue = (ROOT / 'src/region_measurement.rs').read_text()
    at = serial.index('pub fn com1_write(')
    guard = serial[serial.rindex('#[cfg', 0, at):at]
    assert 'feature = "regions-measurement"' in guard, 'diagnostic does not compile the real COM1 route'
    for name in ['emit_claim', 'emit_summary', 'emit_refusal']:
        assert re.search(r'wire::' + name + r'\([\s\S]*?crate::serial::com1_write\s*\)', glue), (name, 'not bound to forced COM1')
    functions = []
    for name in ['byte_out', 'com1_write']:
        match = re.search(r'pub fn ' + name + r'\([^\n]*\) \{[\s\S]*?\n\}', serial)
        assert match, name
        functions.append(match[0])
    build = subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked',
                            '--lib', '--features', 'regions-measurement', '--message-format=json'],
                           cwd=ROOT, env=dict(os.environ, CARGO_PROFILE_DEV_PANIC='unwind'),
                           text=True, capture_output=True)
    (work / 'build.log').write_text(build.stdout + build.stderr)
    assert build.returncode == 0
    records = [json.loads(line) for line in build.stdout.splitlines()]
    library = next(Path(p) for r in records if r.get('reason') == 'compiler-artifact'
                   and r.get('target', {}).get('name') == 'absd_kernel'
                   for p in r['filenames'] if p.endswith('.rlib'))
    deps = sorted({str(Path(p).parent) for r in records if r.get('reason') == 'compiler-artifact'
                   for p in r.get('filenames', []) if p.endswith(('.rlib', '.rmeta'))})
    flags = [f for d in deps for f in ['-L', 'dependency=' + d]]
    body = '\n'.join(functions)
    anchor = 'if MANAGED_PRESENTATION.load(Ordering::Acquire) {'
    assert body.count(anchor) == 1
    cases = [('production', body, 0),
             ('managed-route-omitted', body.replace(anchor, 'if false && MANAGED_PRESENTATION.load(Ordering::Acquire) {'), 101),
             ('unmanaged-route-duplicated', body.replace(anchor, 'if true || MANAGED_PRESENTATION.load(Ordering::Acquire) {'), 101)]
    result_rows = []
    for name, actual, expected in cases:
        source = '''extern crate absd_kernel;
use std::sync::atomic::{AtomicBool,Ordering};
static MANAGED_PRESENTATION:AtomicBool=AtomicBool::new(false);
static mut PHYSICAL:Vec<u8>=Vec::new();
mod sched { pub fn now()->u64 {0} }
fn display_byte_out(byte:u8){unsafe{(*core::ptr::addr_of_mut!(PHYSICAL)).push(byte)}}
''' + actual + r'''
fn main(){
 let expected=b"REGIONS OBSERVER transport fixture\n";
 for managed in [false,true]{
  MANAGED_PRESENTATION.store(managed,Ordering::Release);
  com1_write(std::str::from_utf8(expected).unwrap());
  let actual=unsafe{std::mem::take(&mut *core::ptr::addr_of_mut!(PHYSICAL))};
  assert_eq!(actual,expected,"managed={managed}");
 }
 println!("ACTUAL COM1 BODY OK managed_and_unmanaged_exact=true");
}
'''
        path = work / (name + '.rs')
        path.write_text(source)
        binary = work / name
        compiled = subprocess.run(['rustc', '+1.95.0', '--edition=2024', str(path),
                                   '--extern', 'absd_kernel=' + str(library), *flags,
                                   '-o', str(binary)], capture_output=True, text=True)
        (work / (name + '.compile.log')).write_text(compiled.stdout + compiled.stderr)
        assert compiled.returncode == 0, name
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        (work / (name + '.run.log')).write_text(result.stdout + result.stderr)
        assert result.returncode == expected, (name, result.returncode)
        if expected:
            assert 'panicked' in result.stderr and 'managed=' in result.stderr
        result_rows.append(dict(case=name, source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                                compile_exit=0, run_exit=result.returncode, expected_exit=expected))
        print(name + (': PASS' if expected == 0 else ': negative control rejected'), flush=True)
    (work / 'RESULT.json').write_text(json.dumps(dict(
        scope='actual routing bodies with host byte sink; not UART/guest observation',
        serial_source_sha256=hashlib.sha256(serial.encode()).hexdigest(), cases=result_rows), indent=2) + '\n')


if __name__ == '__main__':
    main()
