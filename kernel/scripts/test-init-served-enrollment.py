#!/usr/bin/env python3
"""Init's settlement of a refused constructor enrollment (B2), with host adapters.

In the accounted profile init enrolls the served worker as the file server's
root constructor. A file server that refuses before readiness ends, and its
issuer with it, racing that enrollment. The kernel then refuses it as stale.
Init must confirm the exact file server ended, collect its last bytes (the
named refusal) and its outcome, and only then let the worker start without
the constructor role. Any other refusal, or a live file server, fails closed.
The controls remove the drain and the end check and must turn cases red.
"""
from pathlib import Path
import argparse
import json
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--work', type=Path, help='retain generated sources and binaries')
args = parser.parse_args()


def item(source, marker):
    start = source.index(marker)
    at = source.index('{', start)
    depth, end = 1, at + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end] + '\n'


def path_mod(name):
    return '#[path=' + json.dumps(str(ROOT / 'user/src' / (name + '.rs'))) + '] mod ' + name + ';\n'


init = (ROOT / 'user/src/bin/init.rs').read_text()
user = (ROOT / 'user/src/lib.rs').read_text()
arm = item(init, 'fn settle_refused_enrollment(')
DRAIN = '                    let logs = finish_fsd_logs(console);\n'
assert arm.count(DRAIN) == 1, 'the settlement no longer drains by this exact call'
WAIT = '                Err(_) => return Err(REFUSED),\n'
assert arm.count(WAIT) == 1, 'the settlement no longer fails closed on a wait error by this exact arm'
STALE = '    if enrolled != absd_abi::syscall::ERROR_STALE {\n'
assert arm.count(STALE) == 1, 'the settlement no longer admits only a stale refusal by this exact test'
start = init.index('ENROLLMENT_SERVER_END_TICKS: u64')
TICKS = 'const ' + init[start:init.index('\n', start) + 1]

# The call site: the refusal settles before the startup record, and only there.
brokered = item(init, 'fn spawn_worker_brokered(')
refusal = brokered.index('if enrolled != absd_abi::syscall::FSD_CONSTRUCTOR_V1 {')
call = brokered.index('settle_refused_enrollment(console, enrolled)?;')
record = brokered.index('startup_writer\n        .write_all(')
assert refusal < call < record, 'enrollment settlement must follow the refusal and precede the startup record'
assert init.count('settle_refused_enrollment(') == 2, 'settlement has exactly one caller'
assert 'return Err("file server constructor enrollment")' not in brokered, 'a direct refusal bypasses settlement'

ADAPTERS = ('#[path=' + json.dumps(str(ROOT / 'abi/src/restart_budget.rs'))
            + '] mod restart_budget;\n'
            + 'static mut FSD_BUDGET_AGE: restart_budget::ServedAge = restart_budget::ServedAge::new();\n'
            + path_mod('logd_policy')) + path_mod('console_lines') + path_mod('service_append') + r'''
use std::collections::VecDeque;
use std::fmt::Write;
use std::sync::Mutex;
const MAX_WRITE: usize = 256;
const SERVER: u64 = 2;
const SERVER_HANDLE: u64 = 77;
static DISPLAY: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static CAPTURE: Mutex<Vec<(u64, u64, u64, Vec<u8>)>> = Mutex::new(Vec::new());
static CLOSED: Mutex<Vec<u64>> = Mutex::new(Vec::new());
static WAITS: Mutex<VecDeque<Result<Outcome, Error>>> = Mutex::new(VecDeque::new());
static WAITED: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
static PIPES: Mutex<[(Vec<u8>, bool); 2]> = Mutex::new([(Vec::new(), true), (Vec::new(), true)]);
#[derive(Clone, Copy)] pub struct Console;
impl Console {
 fn raw(self) -> u64 { 9 }
 fn write_str(self, text: &str) -> Result<(), ()> { self.write_once(text.as_bytes()).map(|_| ()) }
 fn write_diagnostic(self, bytes: &[u8]) -> Result<usize, ()> { self.write_once(bytes) }
 fn write_once(self, bytes: &[u8]) -> Result<usize, ()> {
  assert!(bytes.len() <= MAX_WRITE);
  DISPLAY.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(bytes); Ok(bytes.len())
 }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)] enum Error { Timeout, NoChild, BadHandle }
thread_local! {
 static NOW: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
 static READ_COST: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
fn time() -> u64 { NOW.get() }
impl Error { fn code(self) -> i64 { match self { Error::Timeout => -110, Error::NoChild => -10, Error::BadHandle => -9 } } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome { Exited(u64), Faulted { vector: u64, address: u64 }, Killed }
struct Child(u64);
impl Child { fn from_raw(handle: u64) -> Self { Self(handle) } }
fn wait_timeout(target: Option<Child>, ticks: u64) -> Result<Outcome, Error> {
 WAITED.lock().unwrap_or_else(|e| e.into_inner()).push((target.expect("settlement waits only for the exact server").0, ticks));
 WAITS.lock().unwrap_or_else(|e| e.into_inner()).pop_front().expect("unexpected wait")
}
struct Pipe(usize);
impl Pipe {
 fn from_raw(handle: u64) -> Self { assert!(handle == 11 || handle == 12, "read of a closed reader"); Self(handle as usize - 11) }
 fn read_timeout(&self, bytes: &mut [u8], ticks: u64) -> Result<usize, Error> {
  assert_eq!(ticks, 1);
  NOW.set(time() + READ_COST.get());
  let mut pipes = PIPES.lock().unwrap_or_else(|e| e.into_inner());
  let (data, writers_closed) = &mut pipes[self.0];
  if data.is_empty() && !*writers_closed { return Err(Error::Timeout); }
  let n = data.len().min(bytes.len()); bytes[..n].copy_from_slice(&data[..n]);
  data.drain(..n); Ok(n)
 }
}
fn close(handle: u64) -> Result<(), ()> { CLOSED.lock().unwrap_or_else(|e| e.into_inner()).push(handle); Ok(()) }
mod absd_user { pub mod kernel_log {
 pub fn append_service(console: u64, pid: u64, service: u64, stream: u64,
                       bytes: &[u8]) -> Result<(), i64> {
  assert_eq!(console, 9);
  super::super::CAPTURE.lock().unwrap_or_else(|e| e.into_inner()).push((pid, service, stream, bytes.to_vec()));
  Ok(())
 }
}}
mod absd_abi { pub mod syscall { pub const ERROR_STALE: i64 = -116; } }
mod local_console { pub fn startup_capture_closed() -> bool { false } }
fn getpid() -> u64 { 1 }
static mut SERVICE_APPEND_REFUSALS: service_append::Refusals = service_append::Refusals::new();
static mut FSD_SERVER_PID: u64 = 0;
static mut FSD_SERVER_HANDLE: u64 = 0;
static mut FSD_SERVER_OUTCOME: Option<i64> = None;
'''
for marker in ('pub struct LineBuffer', 'impl LineBuffer', 'impl core::fmt::Write for LineBuffer'):
    ADAPTERS += item(user, marker)
for marker in ('static mut FSD_LOG_READERS', 'static mut FSD_SERIAL_FAILED'):
    start = init.index(marker)
    ADAPTERS += init[start:init.index('\n', start) + 1]
for marker in ('fn service_record(', 'fn service_outcome(', 'fn external_line(', 'fn outcome_status(',
               'fn remaining_wait(', 'fn drain_fsd_logs(', 'fn finish_fsd_logs('):
    ADAPTERS += item(init, marker)
ADAPTERS += TICKS

TESTS = r'''
const REFUSAL: &[u8] = b"RECOVERY WRITABLE REFUSED reason=storage_fence previous=failed fence=none\n";
const WITHHELD: &[u8] = b"SERVED CONSTRUCTOR WITHHELD reason=file_server_ended file_server_status=3\n";
const REFUSED: Result<(), &str> = Err("file server constructor enrollment");
fn boot(stdout: &[u8], waits: &[Result<Outcome, Error>]) {
 NOW.set(0); READ_COST.set(0);
 console_lines::reset();
 DISPLAY.lock().unwrap_or_else(|e| e.into_inner()).clear(); CAPTURE.lock().unwrap_or_else(|e| e.into_inner()).clear(); CLOSED.lock().unwrap_or_else(|e| e.into_inner()).clear();
 WAITED.lock().unwrap_or_else(|e| e.into_inner()).clear();
 *PIPES.lock().unwrap_or_else(|e| e.into_inner()) = [(stdout.to_vec(), true), (Vec::new(), true)];
 *WAITS.lock().unwrap_or_else(|e| e.into_inner()) = waits.iter().copied().collect();
 unsafe { FSD_SERVER_PID = SERVER; FSD_SERVER_HANDLE = SERVER_HANDLE; FSD_SERVER_OUTCOME = None;
          FSD_LOG_READERS = [11, 12]; FSD_SERIAL_FAILED = false; }
}
fn display() -> Vec<u8> { DISPLAY.lock().unwrap_or_else(|e| e.into_inner()).clone() }
fn waited() -> Vec<(u64, u64)> { WAITED.lock().unwrap_or_else(|e| e.into_inner()).clone() }
fn untouched() {
 assert!(display().is_empty(), "nothing may be shown: {:?}", String::from_utf8_lossy(&display()));
 assert!(CAPTURE.lock().unwrap_or_else(|e| e.into_inner()).is_empty() && CLOSED.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
 assert_eq!(unsafe { (FSD_SERVER_HANDLE, FSD_SERVER_OUTCOME, FSD_LOG_READERS) }, (SERVER_HANDLE, None, [11, 12]));
}

#[test] fn an_ended_server_is_settled_before_the_worker_starts_unenrolled() {
 boot(REFUSAL, &[Ok(Outcome::Exited(3))]);
 assert_eq!(settle_refused_enrollment(Console, absd_abi::syscall::ERROR_STALE), Ok(()));
 assert_eq!(waited(), vec![(SERVER_HANDLE, ENROLLMENT_SERVER_END_TICKS)]);
 assert!(ENROLLMENT_SERVER_END_TICKS <= 1_000, "the wait must stay bounded");
 let mut shown = REFUSAL.to_vec(); shown.extend_from_slice(WITHHELD);
 assert_eq!(display(), shown, "the named refusal must reach the console, before the withheld line");
 assert_eq!(*CAPTURE.lock().unwrap_or_else(|e| e.into_inner()), vec![(SERVER, 2, 1, REFUSAL.to_vec()), (SERVER, 2, 3, b"ended status=3".to_vec())]);
 assert_eq!(unsafe { (FSD_SERVER_HANDLE, FSD_SERVER_OUTCOME, FSD_LOG_READERS) }, (0, Some(3), [0, 0]));
}
#[test] fn expiry_records_the_exact_reap_and_refuses_continuation() {
 boot(REFUSAL, &[Ok(Outcome::Exited(3))]);
 READ_COST.set(63);
 assert_eq!(settle_refused_enrollment(Console, absd_abi::syscall::ERROR_STALE),
            Err("file server log drain deadline"));
 assert_eq!(waited(), vec![(SERVER_HANDLE, ENROLLMENT_SERVER_END_TICKS)]);
 assert_eq!(display(), REFUSAL);
 assert_eq!(unsafe { (FSD_SERVER_HANDLE, FSD_SERVER_OUTCOME, FSD_LOG_READERS) }, (0, Some(3), [0, 0]));
 assert_eq!(CLOSED.lock().unwrap().as_slice(), &[11, 12]);
}
#[test] fn a_live_server_fails_closed_and_nothing_is_drained() {
 boot(REFUSAL, &[Err(Error::Timeout)]);
 assert_eq!(settle_refused_enrollment(Console, absd_abi::syscall::ERROR_STALE), REFUSED);
 assert_eq!(waited(), vec![(SERVER_HANDLE, ENROLLMENT_SERVER_END_TICKS)]);
 untouched();
}
#[test] fn a_wait_error_fails_closed() {
 boot(REFUSAL, &[Err(Error::BadHandle)]);
 assert_eq!(settle_refused_enrollment(Console, absd_abi::syscall::ERROR_STALE), REFUSED);
 untouched();
}
#[test] fn any_other_refusal_fails_closed_without_waiting() {
 for code in [-1i64, -13, -22, -9, 0, 1, 0x4653_4443_0001] {
  boot(REFUSAL, &[]);
  assert_eq!(settle_refused_enrollment(Console, code), REFUSED, "code {code}");
  assert!(waited().is_empty());
  untouched();
 }
}
#[test] fn an_already_reaped_server_is_not_waited_for_again() {
 boot(b"", &[]);
 unsafe { FSD_SERVER_HANDLE = 0; FSD_SERVER_OUTCOME = Some(3); FSD_LOG_READERS = [0, 0]; }
 assert_eq!(settle_refused_enrollment(Console, absd_abi::syscall::ERROR_STALE), Ok(()));
 assert!(waited().is_empty());
 assert_eq!(display(), WITHHELD);
}
#[test] fn no_server_handle_and_no_outcome_fails_closed() {
 boot(b"", &[]);
 unsafe { FSD_SERVER_HANDLE = 0; }
 assert_eq!(settle_refused_enrollment(Console, absd_abi::syscall::ERROR_STALE), REFUSED);
 assert!(waited().is_empty() && display().is_empty());
}
'''
NAMES = 7
CONTROLS = {
    'drain': (DRAIN, '                    let logs = Ok(());\n', ['an_ended_server_is_settled_before_the_worker_starts_unenrolled',
                                                                    'expiry_records_the_exact_reap_and_refuses_continuation']),
    'propagation': ('logs?;', 'let _ = logs;', ['expiry_records_the_exact_reap_and_refuses_continuation']),
    'end-check': (WAIT, '                Err(_) => 0,\n',
                  ['a_live_server_fails_closed_and_nothing_is_drained', 'a_wait_error_fails_closed']),
    'stale-check': (STALE, '    if false {\n', ['any_other_refusal_fails_closed_without_waiting']),
}


def build(out, name, arm_source):
    source = out / (name + '.rs')
    source.write_text(ADAPTERS + arm_source + TESTS)
    subprocess.run(['rustc', '--edition=2024', '--test', '-Adead_code', '-Aunused',
                    str(source), '-o', str(out / name)], check=True)
    return subprocess.run([str(out / name), '--test-threads=1', '--skip', 'logd_policy::',
                           '--skip', 'restart_budget::'], capture_output=True, text=True)


with tempfile.TemporaryDirectory(prefix='absd-served-enrollment-') as temporary:
    out = args.work.resolve() if args.work else Path(temporary)
    out.mkdir(exist_ok=True, parents=True)
    actual = build(out, 'actual', arm)
    sys.stdout.write(actual.stdout)
    if actual.returncode != 0:
        sys.stderr.write(actual.stderr)
        raise SystemExit('init served enrollment settlement: FAILED')
    assert f'test result: ok. {NAMES} passed' in actual.stdout
    for label, (old, new, expect) in CONTROLS.items():
        control = build(out, 'control-' + label, arm.replace(old, new))
        red = sorted(line.split()[1] for line in control.stdout.splitlines()
                     if line.startswith('test ') and line.endswith('FAILED'))
        if control.returncode == 0 or red != sorted(expect):
            sys.stdout.write(control.stdout)
            raise SystemExit(f'control without the {label} did not fail as expected: {red}')
        print(f'control without the {label}: {len(red)} of {NAMES} red, as required')
    print('init served enrollment settlement: PASS')
