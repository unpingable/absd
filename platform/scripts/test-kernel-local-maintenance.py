#!/usr/bin/env python3
"""Compose the real kernel Router/Relay with the real managed local console.

Only primitive FIFO capacity/writes and child I/O are substituted. This is a
host source-correspondence control, not native syscall or physical input proof.
Run after prepare-and-build supplies ssh/tree. --legacy-source explicitly uses
an offline pre-fix extraction, never an unmodified historical kernel claim.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TEST = 'local_console::tests::kernel_relay_maintenance_traces_reach_actual_manager'
CASES = ('one-free-byte', 'transfer-boundary', 'repeated-maintenance', 'quarantine')
GENERATOR = r'''
#[path=ROUTER_PATH]
mod router;
use router::{Action, Relay};
use std::collections::VecDeque;
MAX_WRITE_SOURCE

// Primitive substitute only: the real write accepts min(request, space,
// MAX_WRITE); actual Relay::publish chooses the request and mutates its queue.
#[derive(Default)]
struct Fifo { bytes: VecDeque<u8> }
impl Fifo {
    fn publish(&mut self, relay: &mut Relay, space: usize) {
        relay.publish(1, 1, space, MAX_WRITE, |request| {
            let n = request.len().min(space).min(MAX_WRITE);
            self.bytes.extend(&request[..n]);
            Ok(n)
        });
    }
    fn read(&mut self, case: &str, step: &str, maximum: usize, active: usize, maintenance: bool, quarantine: bool) {
        let n = maximum.min(self.bytes.len());
        let bytes: Vec<u8> = self.bytes.drain(..n).collect();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        println!("{case}\t{step}\t{active}\t{}\t{}\t{hex}", u8::from(maintenance), u8::from(quarantine));
    }
}
fn physical(router: &mut router::Router, relay: &mut Relay, bytes: &[u8]) {
    for &byte in bytes {
        // This byte schedule has no elapsed time (prefix expiry is tested in the kernel).
        match router.input(byte, 0) {
            Action::Forward(bytes, n) => relay.enqueue(&bytes[..n]),
            Action::Kernel => relay.enter_maintenance(),
            Action::Resume => relay.enqueue(b"\x1dr"),
            Action::Help | Action::None => {},
        }
    }
}
fn main() {
    let case = std::env::args().nth(1).expect("case");
    let mut router = router::Router::default();
    let mut relay = Relay::new();
    let mut fifo = Fifo::default();
    println!("kernel-local-maintenance-v1");
    match case.as_str() {
        "one-free-byte" | "quarantine" => {
            let quarantined = case == "quarantine";
            physical(&mut router, &mut relay, b"\x1d2");
            fifo.publish(&mut relay, 1);
            fifo.read(&case,"space-one",usize::MAX,0,false,quarantined);
            physical(&mut router, &mut relay, b"\x1dk");
            fifo.publish(&mut relay, 2);
            fifo.read(&case,"maintenance-entry",usize::MAX,0,true,quarantined);
            physical(&mut router, &mut relay, b"must-not-reach-a-child\r\x03");
            fifo.publish(&mut relay, 256);
            fifo.read(&case,"maintenance-body",usize::MAX,0,true,quarantined);
            physical(&mut router, &mut relay, b"\x1dr");
            fifo.publish(&mut relay, 1);
            fifo.read(&case,"resume-space-one",usize::MAX,0,true,quarantined);
            fifo.publish(&mut relay, 2);
            fifo.read(&case,"resume-complete",usize::MAX,0,false,quarantined);
            physical(&mut router, &mut relay, if quarantined {b"\x1d2q\r"} else {b"q"});
            fifo.publish(&mut relay, 256);
            fifo.read(&case,"fresh-input",usize::MAX,0,false,quarantined);
        }
        "transfer-boundary" => {
            physical(&mut router,&mut relay,&[b'x';255]);
            physical(&mut router,&mut relay,b"\x1d2");
            fifo.publish(&mut relay,8192);
            fifo.read(&case,"maximum-write-boundary",usize::MAX,0,false,false);
            physical(&mut router,&mut relay,b"\x1dk");
            fifo.publish(&mut relay,2);
            fifo.read(&case,"maintenance-entry",usize::MAX,0,true,false);
            physical(&mut router,&mut relay,b"\x1dr");
            fifo.publish(&mut relay,2);
            fifo.read(&case,"resume",usize::MAX,0,false,false);
            physical(&mut router,&mut relay,b"q");
            fifo.publish(&mut relay,256);
            fifo.read(&case,"fresh-input",usize::MAX,0,false,false);
        }
        "repeated-maintenance" => {
            physical(&mut router,&mut relay,b"\x1d2");
            fifo.publish(&mut relay,2);
            fifo.read(&case,"selector-prefix-read",1,0,false,false);
            physical(&mut router,&mut relay,b"\x1dk");
            fifo.publish(&mut relay,2);
            fifo.read(&case,"selector-and-maintenance-prefix",2,1,false,false);
            physical(&mut router,&mut relay,b"\x1dk");
            fifo.publish(&mut relay,2);
            fifo.read(&case,"repeated-maintenance-complete",usize::MAX,1,true,false);
            physical(&mut router,&mut relay,b"ignored-maintenance-text\r\x1dr");
            fifo.publish(&mut relay,2);
            fifo.read(&case,"resume-prefix-read",1,1,true,false);
            physical(&mut router,&mut relay,b"q");
            fifo.publish(&mut relay,256);
            fifo.read(&case,"resume-before-fresh-key",usize::MAX,1,false,false);
        }
        _ => panic!("unknown case"),
    }
    assert!(fifo.bytes.is_empty());
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--target-dir', type=Path,
                        default=Path(os.environ.get('CARGO_TARGET_DIR', ROOT / '.host-target-ssh')))
    parser.add_argument('--work', type=Path, help='retain small traces, hashes and results')
    parser.add_argument('--release', action='store_true', help='reuse the canonical SSH release host profile')
    parser.add_argument('--legacy-source', type=Path,
                        help='explicit offline legacy Relay extraction with the same publish interface')
    args = parser.parse_args()
    kernel = args.kernel.resolve()
    relay = args.legacy_source.resolve() if args.legacy_source else kernel / 'user/src/console_router.rs'
    sources = [Path(__file__).resolve(), relay, kernel/'user/src/console_router.rs',
               kernel/'user/src/local_console.rs', kernel/'user/src/lib.rs',
               kernel/'src/syscalls.rs', kernel/'src/object.rs',
               ROOT/'served-core/src/local_console.rs', ROOT/'served-core/src/local_console_tests.rs',
               ROOT/'served-core/src/foreground.rs', ROOT/'ssh/terminal/src/keyboard.rs']
    identities = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in sources}
    max_write = next(line for line in (kernel/'user/src/lib.rs').read_text().splitlines()
                     if line.startswith('pub const MAX_WRITE:'))
    if not (ROOT/'ssh/tree/sunset/Cargo.toml').is_file():
        parser.error('ssh/tree is absent; run the established prepare-and-build stage first')
    source_record = {
        'scope': __doc__, 'mode': 'explicit offline legacy extraction' if args.legacy_source else 'current kernel source',
        'kernel': str(kernel), 'relay_source': str(relay), 'sha256': identities,
        'schedule_template_sha256': hashlib.sha256(GENERATOR.encode()).hexdigest(),
        'consumer_test': TEST, 'cases': CASES,
    }
    # A private /tmp cwd avoids the platform's native build-std configuration.
    # Do not change crate features, dependencies or inherited RUSTFLAGS.
    with tempfile.TemporaryDirectory(prefix='absd-kernel-maintenance-') as temporary:
        private = Path(temporary)
        work = args.work.resolve() if args.work else private/'records'
        work.mkdir(parents=True, exist_ok=True)
        wrapper = private/'relay-traces.rs'
        wrapper.write_text(GENERATOR.replace('ROUTER_PATH', json.dumps(str(relay)))
                           .replace('MAX_WRITE_SOURCE', max_write))
        source_record['wrapper_sha256'] = hashlib.sha256(wrapper.read_bytes()).hexdigest()
        (work/'SOURCE.json').write_text(json.dumps(source_record,indent=2)+'\n')
        print(json.dumps(source_record,sort_keys=True),flush=True)
        binary = private/'relay-traces'
        subprocess.run(['rustc','--edition=2024','-Adead_code',str(wrapper),'-o',str(binary)],
                       cwd=private, check=True)
        env = dict(os.environ, CARGO_TARGET_DIR=str(args.target_dir.resolve()),
                   CARGO_BUILD_JOBS='1', CARGO_INCREMENTAL='0',
                   CARGO_PROFILE_DEV_DEBUG='0', CARGO_PROFILE_TEST_DEBUG='0')
        results = []
        for case in CASES:
            trace = work/(case+'.trace')
            generated = subprocess.run([str(binary),case],cwd=private,capture_output=True,text=True,check=True)
            trace.write_text(generated.stdout)
            env['ABSD_KERNEL_MAINTENANCE_TRACES'] = str(trace)
            command = ['cargo','test','--manifest-path',str(ROOT/'ssh/Cargo.toml'),
                       '--bin','sshd','--target','x86_64-unknown-linux-gnu','--offline','--locked','-j1',
                       *(['--release'] if args.release else []),
                       TEST,'--','--ignored','--exact','--test-threads=1','--nocapture']
            run = subprocess.run(command,cwd=private,env=env,capture_output=True,text=True)
            output = run.stdout+run.stderr
            (work/(case+'.log')).write_text(output)
            # A matching name, ignored test or missing stage must never count
            # as a pass without executing exactly this real consumer control.
            executed = 'running 1 test' in output and f'test {TEST} ...' in output
            passed = run.returncode == 0 and executed and '1 passed; 0 failed' in output
            row = {'case':case,'returncode':run.returncode,'executed_exact_test':executed,
                   'passed':passed,'trace_sha256':hashlib.sha256(trace.read_bytes()).hexdigest()}
            results.append(row)
            print(json.dumps(row,sort_keys=True),flush=True)
            if not passed:
                print(output,flush=True)
        (work/'RESULTS.json').write_text(json.dumps(results,indent=2)+'\n')
        if not all(row['passed'] for row in results):
            raise SystemExit('kernel/Manager composition failed; see exact consumer results')
    print('KERNEL LOCAL MAINTENANCE: four actual Relay/Manager compositions passed')


if __name__ == '__main__':
    main()
