#!/usr/bin/env python3
"""Init's own orphan-reap arm for an ended file server, with host adapters.

The file server can write its last line and exit between the supervision
pass's drain and its reap. The arm that reaps it must collect those bytes
itself: the error it returns leads to recovery, which never drains them.
The control removes the arm's drain and must turn the window cases red.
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
arm = item(init, 'fn reap_adopted_orphans(')
DRAIN = '                finish_fsd_logs(console);\n'
assert arm.count(DRAIN) == 1, 'the file server reap arm no longer drains by this exact call'

ADAPTERS = path_mod('logd_policy') + path_mod('console_lines') + path_mod('service_append') + r'''
use std::collections::VecDeque;
use std::fmt::Write;
use std::sync::Mutex;
const MAX_WRITE: usize = 256;
const SERVER: u64 = 2;
const WORKER: u64 = 3;
static DISPLAY: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static CAPTURE: Mutex<Vec<(u64, u64, u64, Vec<u8>)>> = Mutex::new(Vec::new());
static CLOSED: Mutex<Vec<u64>> = Mutex::new(Vec::new());
static WAITS: Mutex<VecDeque<WaitResult>> = Mutex::new(VecDeque::new());
// Per reader: bytes still in the pipe, and whether every writer has closed.
static PIPES: Mutex<[(Vec<u8>, bool); 2]> = Mutex::new([(Vec::new(), true), (Vec::new(), true)]);
static READ_TICKS: Mutex<u64> = Mutex::new(0);
#[derive(Clone, Copy)] pub struct Console;
impl Console {
 fn raw(self) -> u64 { 9 }
 fn write_str(self, text: &str) -> Result<(), ()> { self.write_once(text.as_bytes()).map(|_| ()) }
 fn write_once(self, bytes: &[u8]) -> Result<usize, ()> {
  assert!(bytes.len() <= MAX_WRITE);
  DISPLAY.lock().unwrap().extend_from_slice(bytes); Ok(bytes.len())
 }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)] enum Error { Timeout, NoChild }
impl Error { fn code(self) -> i64 { match self { Error::Timeout => -110, Error::NoChild => -10 } } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome { Exited(u64), Faulted { vector: u64, address: u64 }, Killed }
#[derive(Clone, Copy)] struct WaitResult { pid: u64, outcome: Outcome }
struct Child;
impl Child { fn from_raw(_: u64) -> Self { Self } }
fn wait_timeout(_: Option<Child>, _: u64) -> Result<WaitResult, Error> { Err(Error::NoChild) }
fn wait_any_timeout(ticks: u64) -> Result<WaitResult, Error> {
 assert_eq!(ticks, 1);
 WAITS.lock().unwrap().pop_front().ok_or(Error::Timeout)
}
struct Pipe(usize);
impl Pipe {
 fn from_raw(handle: u64) -> Self { assert!(handle == 11 || handle == 12, "read of a closed reader"); Self(handle as usize - 11) }
 fn read_timeout(&self, bytes: &mut [u8], ticks: u64) -> Result<usize, Error> {
  assert_eq!(ticks, 1);
  assert!(!CLOSED.lock().unwrap().contains(&(self.0 as u64 + 11)), "read after close");
  let mut pipes = PIPES.lock().unwrap();
  let (data, writers_closed) = &mut pipes[self.0];
  if data.is_empty() && !*writers_closed {
   *READ_TICKS.lock().unwrap() += ticks;
   return Err(Error::Timeout);
  }
  let n = data.len().min(bytes.len()); bytes[..n].copy_from_slice(&data[..n]);
  data.drain(..n); Ok(n)
 }
}
fn close(handle: u64) -> Result<(), ()> { CLOSED.lock().unwrap().push(handle); Ok(()) }
mod absd_user { pub mod kernel_log {
 pub fn append_service(console: u64, pid: u64, service: u64, stream: u64,
                       bytes: &[u8]) -> Result<(), i64> {
  assert_eq!(console, 9);
  super::super::CAPTURE.lock().unwrap().push((pid, service, stream, bytes.to_vec()));
  Ok(())
 }
}}
mod local_console { pub fn startup_capture_closed() -> bool { false } }
fn getpid() -> u64 { 1 }
const LOGD_PRESENT: bool = true;
static mut LOGD_CHILD: u64 = 0;
static mut LOGD_PID: u64 = 0;
static mut LOGD_UNKNOWN_REAP: logd_policy::ReapGuard = logd_policy::ReapGuard::new();
static mut LOGD_POLICY: logd_policy::Policy = logd_policy::Policy::new();
fn logd_release_streams(_: Console) { panic!("no logger in this fixture") }
fn logd_ended(_: Console, _: u64, _: i64) { panic!("no logger in this fixture") }
fn service_control_ended(_: Console, _: u64, _: Outcome) { panic!("no logger in this fixture") }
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
               'fn fsd_boot(', 'fn drain_fsd_logs(', 'fn finish_fsd_logs('):
    ADAPTERS += item(init, marker)

TESTS = r'''
const LAST: &[u8] = b"FSD QUALIFICATION EXIT status=7\n";
fn boot(stdout: &[u8], stderr: &[u8], writers_closed: bool, waits: &[WaitResult]) {
 console_lines::reset();
 DISPLAY.lock().unwrap().clear(); CAPTURE.lock().unwrap().clear(); CLOSED.lock().unwrap().clear();
 *PIPES.lock().unwrap() = [(stdout.to_vec(), writers_closed), (stderr.to_vec(), writers_closed)];
 *READ_TICKS.lock().unwrap() = 0;
 *WAITS.lock().unwrap() = waits.iter().copied().collect();
 unsafe { FSD_SERVER_PID = SERVER; FSD_SERVER_HANDLE = 77; FSD_SERVER_OUTCOME = None;
          FSD_LOG_READERS = [11, 12]; FSD_SERIAL_FAILED = false; LOGD_CHILD = 0; LOGD_PID = 0; }
}
fn ended(pid: u64, status: u64) -> WaitResult { WaitResult { pid, outcome: Outcome::Exited(status) } }
fn display() -> Vec<u8> { DISPLAY.lock().unwrap().clone() }
fn readers() -> [u64; 2] { unsafe { FSD_LOG_READERS } }
fn closed() -> Vec<u64> { let mut c = CLOSED.lock().unwrap().clone(); c.sort(); c }

#[test] fn last_line_written_between_drain_and_reap_reaches_console_and_record() {
 // The pass's top drain already ran and found nothing; then the server
 // wrote its last line and exited; now the 100-tick reap finds it.
 boot(b"", b"", false, &[ended(SERVER, 7)]);
 assert!(drain_fsd_logs(Console));
 PIPES.lock().unwrap()[0] = (LAST.to_vec(), true);
 PIPES.lock().unwrap()[1].1 = true;
 assert_eq!(reap_adopted_orphans(Console, WORKER), Err("file server ended while the worker ran"));
 assert_eq!(display(), LAST, "the server's last line is missing from the console");
 assert_eq!(*CAPTURE.lock().unwrap(), vec![(SERVER, 2, 1, LAST.to_vec()), (SERVER, 2, 3, b"ended status=7".to_vec())],
            "the last bytes must be recorded, and before the outcome");
 assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
 assert_eq!(unsafe { (FSD_SERVER_HANDLE, FSD_SERVER_OUTCOME) }, (0, Some(7)));
}
#[test] fn both_streams_and_an_unterminated_tail_are_kept() {
 let long = [b'z'; 700];
 boot(&long, b"fsd: fatal", true, &[ended(SERVER, 7)]);
 assert_eq!(reap_adopted_orphans(Console, WORKER), Err("file server ended while the worker ran"));
 let capture = CAPTURE.lock().unwrap().clone();
 let stream = |n: u64| capture.iter().filter(|r| r.2 == n).flat_map(|r| r.3.clone()).collect::<Vec<u8>>();
 assert_eq!(stream(1), long);
 assert_eq!(stream(2), b"fsd: fatal");
 assert_eq!(capture.last().unwrap(), &(SERVER, 2, 3, b"ended status=7".to_vec()));
 let shown = String::from_utf8(display()).unwrap();
 assert_eq!(shown.matches('z').count(), 700);
 assert!(shown.contains("fsd: fatal [console partial]\n"), "{shown:?}");
 assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
}
#[test] fn a_held_open_pipe_costs_a_bounded_wait_and_does_not_stop_recovery() {
 // Some other holder keeps both write ends open and writes nothing.
 boot(b"", b"", false, &[ended(SERVER, 7)]);
 assert_eq!(reap_adopted_orphans(Console, WORKER), Err("file server ended while the worker ran"));
 let ticks = *READ_TICKS.lock().unwrap();
 assert!(ticks <= 32, "the drain waited {ticks} ticks on a wedged pipe");
 assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
 assert_eq!(*CAPTURE.lock().unwrap(), vec![(SERVER, 2, 3, b"ended status=7".to_vec())]);
}
#[test] fn bytes_ahead_of_a_held_open_pipe_are_still_collected() {
 boot(LAST, b"", false, &[ended(SERVER, 7)]);
 assert_eq!(reap_adopted_orphans(Console, WORKER), Err("file server ended while the worker ran"));
 assert_eq!(display(), LAST);
 assert!(*READ_TICKS.lock().unwrap() <= 32);
 assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
}
#[test] fn server_then_worker_in_one_pass_drains_once() {
 boot(LAST, b"", true, &[ended(SERVER, 0), ended(WORKER, 0)]);
 assert_eq!(reap_adopted_orphans(Console, WORKER), Ok(Some(Outcome::Exited(0))));
 assert_eq!(display(), LAST);
 // The caller's own end-of-service finish follows; it must add nothing.
 finish_fsd_logs(Console);
 assert_eq!(display(), LAST);
 assert_eq!(*CAPTURE.lock().unwrap(), vec![(SERVER, 2, 1, LAST.to_vec()), (SERVER, 2, 3, b"ended status=0".to_vec())]);
 assert_eq!(closed(), vec![11, 12]);
}
#[test] fn no_ended_child_leaves_the_server_streams_alone() {
 boot(LAST, b"", false, &[]);
 assert_eq!(reap_adopted_orphans(Console, WORKER), Ok(None));
 assert!(display().is_empty() && closed().is_empty());
 assert_eq!(readers(), [11, 12]);
}
'''
WINDOW = ['last_line_written_between_drain_and_reap_reaches_console_and_record',
          'both_streams_and_an_unterminated_tail_are_kept',
          'bytes_ahead_of_a_held_open_pipe_are_still_collected',
          'server_then_worker_in_one_pass_drains_once']


def build(out, name, arm_source):
    source = out / (name + '.rs')
    source.write_text(ADAPTERS + arm_source + TESTS)
    subprocess.run(['rustc', '--edition=2024', '--test', '-Adead_code', '-Aunused',
                    str(source), '-o', str(out / name)], check=True)
    return subprocess.run([str(out / name), '--test-threads=1', '--skip', 'logd_policy::'], capture_output=True, text=True)


with tempfile.TemporaryDirectory(prefix='absd-fsd-reap-drain-') as temporary:
    out = args.work.resolve() if args.work else Path(temporary)
    out.mkdir(exist_ok=True, parents=True)
    actual = build(out, 'actual', arm)
    sys.stdout.write(actual.stdout)
    if actual.returncode != 0:
        sys.stderr.write(actual.stderr)
        raise SystemExit('init file server reap drain: FAILED')
    assert 'test result: ok. 6 passed' in actual.stdout
    control = build(out, 'control', arm.replace(DRAIN, ''))
    red = sorted(line.split()[1] for line in control.stdout.splitlines()
                 if line.startswith('test ') and line.endswith('FAILED'))
    if control.returncode == 0 or red != sorted(WINDOW + ['a_held_open_pipe_costs_a_bounded_wait_and_does_not_stop_recovery']):
        sys.stdout.write(control.stdout)
        raise SystemExit(f'control without the reap-arm drain did not fail as expected: {red}')
    print(f'control without the reap-arm drain: {len(red)} of 6 red, as required')
    print('init file server reap drain: PASS')
