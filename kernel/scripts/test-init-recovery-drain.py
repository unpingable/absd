#!/usr/bin/env python3
"""Init's orphan-reap and served-recovery paths, with host adapters.

The file server can write its last line and exit between the supervision
pass's drain and its reap. The arm that reaps it must collect those bytes
itself to record them before the outcome. A worker failure can also take
init directly to recovery with the FSD age receipt still in the pipe.
The controls independently remove each path's final drain.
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
program = (ROOT / 'abi/src/program.rs').read_text()
arm = item(init, 'fn reap_adopted_orphans(')
recovery = item(init, 'fn recover_served(')
DRAIN = '                let logs = finish_fsd_logs(console);\n'
RECOVERY_DRAIN = '    let logs = finish_fsd_logs(console);\n'
assert arm.count(DRAIN) == 1, 'the file server reap arm no longer drains by this exact call'

ADAPTERS = ('#[path=' + json.dumps(str(ROOT / 'abi/src/restart_budget.rs'))
            + '] mod restart_budget;\n'
            + 'static mut FSD_BUDGET_AGE: restart_budget::ServedAge = restart_budget::ServedAge::new();\n'
            + path_mod('logd_policy')) + path_mod('console_lines') + path_mod('service_append') + r'''
use std::collections::VecDeque;
use std::fmt::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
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
static RECOVERING: AtomicBool = AtomicBool::new(false);
// A slow console: every diagnostic write times out.
static DIAGNOSTICS_REFUSED: AtomicBool = AtomicBool::new(false);
// What the logger could still collect, and what was displayed at the reset.
static LOGGED: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
static SHOWN_AT_RESET: Mutex<Vec<u8>> = Mutex::new(Vec::new());
#[derive(Debug, PartialEq, Eq)]
enum MachineAction { Reset, Stop(u64) }
static MACHINE_ACTION: Mutex<Option<MachineAction>> = Mutex::new(None);
#[derive(Clone, Copy)] pub struct Console;
impl Console {
 fn raw(self) -> u64 { 9 }
 fn write_str(self, text: &str) -> Result<(), ()> { self.write_once(text.as_bytes()).map(|_| ()) }
 fn write_diagnostic(self,bytes: &[u8])->Result<usize,()>{
  if DIAGNOSTICS_REFUSED.load(Ordering::Relaxed) { return Err(()); }
  self.write_once(bytes)
 }
 fn write_once(self, bytes: &[u8]) -> Result<usize, ()> {
  assert!(bytes.len() <= MAX_WRITE);
  DISPLAY.lock().unwrap().extend_from_slice(bytes); Ok(bytes.len())
 }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)] enum Error { Timeout, NoChild, Invalid }
impl Error { fn code(self) -> i64 { match self { Error::Timeout => -110, Error::NoChild => -10, Error::Invalid => -22 } } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome { Exited(u64), Faulted { vector: u64, address: u64 }, Killed }
#[derive(Clone, Copy)] struct WaitResult { pid: u64, outcome: Outcome }
struct Child;
impl Child { fn from_raw(_: u64) -> Self { Self } }
fn wait_timeout(_: Option<Child>, _: u64) -> Result<WaitResult, Error> { Err(Error::NoChild) }
fn wait_any_timeout(ticks: u64) -> Result<WaitResult, Error> {
 assert_eq!(ticks, 1);
 let empty = if RECOVERING.load(Ordering::Relaxed) { Error::NoChild } else { Error::Timeout };
 WAITS.lock().unwrap().pop_front().ok_or(empty)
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
mod absd_user {
 pub fn sleep(_: u64) {}
 pub mod kernel_log {
 pub fn append_service(console: u64, pid: u64, service: u64, stream: u64,
                       bytes: &[u8]) -> Result<(), i64> {
  assert_eq!(console, 9);
  super::super::CAPTURE.lock().unwrap().push((pid, service, stream, bytes.to_vec()));
  Ok(())
 }
}}
mod local_console {
 use super::Console;
 pub fn startup_capture_closed() -> bool { false }
 pub fn enabled() -> bool { false }
 pub fn hold(_: Console, _: &str, _: Option<&str>) { panic!("unexpected local hold") }
 pub fn release(_: Console) {}
}
mod init_failure {
 pub fn report(_: super::Console, _: &str, _: Option<u64>, _: &str) {
  panic!("unexpected pre-ready refusal");
 }
}
static mut SERVED_READY: bool = true;
static mut SERVED_READY_PROBE: program::ServedReadyProbe = program::ServedReadyProbe::new();
static mut SERVED_WORKER_HANDLE: u64 = 0;
static mut MACHINE: u64 = 1;
fn time() -> u64 { restart_budget::SERVED.period }
static mut SERVED_BLOCK:u64=0;
fn inspect_unfenced(_:Console,_:u64){panic!("unexpected inspection")}
fn finish_inspection(_:Console,_:&str,_:())->i32{panic!("unexpected inspection")}
fn logd_finish(_: Console) -> Result<(), &'static str> {
 *LOGGED.lock().unwrap() = CAPTURE.lock().unwrap().iter().map(|r| r.3.clone()).collect();
 Ok(())
}
fn stop_served_process(_: Console, _: &str, _: u64) -> Option<i64> { None }
fn pre_ready_hold_reason(reason: &'static str, _: Option<i64>) -> &'static str { reason }
fn machine_recover(_: u64) -> Error {
 *SHOWN_AT_RESET.lock().unwrap() = DISPLAY.lock().unwrap().clone();
 *MACHINE_ACTION.lock().unwrap() = Some(MachineAction::Reset);
 Error::Invalid
}
fn machine_stop(_: u64, code: u64) -> Error {
 *MACHINE_ACTION.lock().unwrap() = Some(MachineAction::Stop(code));
 Error::Invalid
}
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
def source_line(source, marker):
    start = source.index(marker)
    return source[start:source.index('\n', start) + 1]


for marker in ('static mut FSD_LOG_READERS', 'static mut FSD_SERIAL_FAILED',
               'const SERVED_RECOVERY_DRAIN_TICKS:'):
    ADAPTERS += source_line(init, marker)
ADAPTERS += 'mod program { use super::restart_budget;\n'
for marker in ('pub const WORKER_NAME:', 'pub const FSD_ENTRY_UNFENCED_STATUS:', 'pub const FSD_ENTRY_STATE_REFUSED_STATUS:', 'pub const SERVED_RECOVERY_BUDGET:', 'pub const SERVED_RECOVERY_BUDGET_STOP_CODE:',
               'pub const SERVED_RECOVERY_UNKNOWN_STOP_CODE:'):
    ADAPTERS += source_line(program, marker)
for marker in ('pub enum RecoveryDecision', 'pub const fn recovery_decision(',
               'pub struct ServedReadyProbe', 'impl ServedReadyProbe'):
    ADAPTERS += item(program, marker)
ADAPTERS += '}\n'
for marker in ('fn service_record(', 'fn service_outcome(', 'fn external_line(', 'fn line_of(', 'fn outcome_status(',
               'fn remaining_wait(', 'fn fsd_boot(', 'fn drain_fsd_logs(', 'fn finish_fsd_logs('):
    ADAPTERS += item(init, marker)

TESTS = r'''
const LAST: &[u8] = b"FSD QUALIFICATION EXIT status=7\n";
fn boot(stdout: &[u8], stderr: &[u8], writers_closed: bool, waits: &[WaitResult]) {
 console_lines::reset();
 DISPLAY.lock().unwrap().clear(); CAPTURE.lock().unwrap().clear(); CLOSED.lock().unwrap().clear();
 *PIPES.lock().unwrap() = [(stdout.to_vec(), writers_closed), (stderr.to_vec(), writers_closed)];
 *READ_TICKS.lock().unwrap() = 0;
 *WAITS.lock().unwrap() = waits.iter().copied().collect();
 RECOVERING.store(false, Ordering::Relaxed);
 DIAGNOSTICS_REFUSED.store(false, Ordering::Relaxed);
 *MACHINE_ACTION.lock().unwrap() = None;
 unsafe { FSD_SERVER_PID = SERVER; FSD_SERVER_HANDLE = 77; FSD_SERVER_OUTCOME = None;
          FSD_LOG_READERS = [11, 12]; FSD_SERIAL_FAILED = false; LOGD_CHILD = 0; LOGD_PID = 0;
          FSD_BUDGET_AGE = restart_budget::ServedAge::new(); }
}
fn ended(pid: u64, status: u64) -> WaitResult { WaitResult { pid, outcome: Outcome::Exited(status) } }
fn display() -> Vec<u8> { DISPLAY.lock().unwrap().clone() }
fn readers() -> [u64; 2] { unsafe { FSD_LOG_READERS } }
fn closed() -> Vec<u64> { let mut c = CLOSED.lock().unwrap().clone(); c.sort(); c }

#[test] fn last_line_written_between_drain_and_reap_reaches_console_and_record() {
 // The pass's top drain already ran and found nothing; then the server
 // wrote its last line and exited; now the 100-tick reap finds it.
 boot(b"", b"", false, &[ended(SERVER, 7)]);
 assert!(drain_fsd_logs(Console,u64::MAX).unwrap());
 PIPES.lock().unwrap()[0] = (LAST.to_vec(), true);
 PIPES.lock().unwrap()[1].1 = true;
 assert_eq!(reap_adopted_orphans(Console, WORKER, u64::MAX), Err("file server ended while the worker ran"));
 assert_eq!(display(), LAST, "the server's last line is missing from the console");
 assert_eq!(*CAPTURE.lock().unwrap(), vec![(SERVER, 2, 1, LAST.to_vec()), (SERVER, 2, 3, b"ended status=7".to_vec())],
            "the last bytes must be recorded, and before the outcome");
 assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
 assert_eq!(unsafe { (FSD_SERVER_HANDLE, FSD_SERVER_OUTCOME) }, (0, Some(7)));
}
#[test] fn both_streams_and_an_unterminated_tail_are_kept() {
 let long = [b'z'; 700];
 boot(&long, b"fsd: fatal", true, &[ended(SERVER, 7)]);
 assert_eq!(reap_adopted_orphans(Console, WORKER, u64::MAX), Err("file server ended while the worker ran"));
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
 assert_eq!(reap_adopted_orphans(Console, WORKER, u64::MAX), Err("file server ended while the worker ran"));
 let ticks = *READ_TICKS.lock().unwrap();
 assert!(ticks <= 32, "the drain waited {ticks} ticks on a wedged pipe");
 assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
 assert_eq!(*CAPTURE.lock().unwrap(), vec![(SERVER, 2, 3, b"ended status=7".to_vec())]);
}
#[test] fn bytes_ahead_of_a_held_open_pipe_are_still_collected() {
 boot(LAST, b"", false, &[ended(SERVER, 7)]);
 assert_eq!(reap_adopted_orphans(Console, WORKER, u64::MAX), Err("file server ended while the worker ran"));
 assert_eq!(display(), LAST);
 assert!(*READ_TICKS.lock().unwrap() <= 32);
 assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
}
#[test] fn server_then_worker_in_one_pass_drains_once() {
 boot(LAST, b"", true, &[ended(SERVER, 0), ended(WORKER, 0)]);
 assert_eq!(reap_adopted_orphans(Console, WORKER, u64::MAX), Ok(Some(Outcome::Exited(0))));
 assert_eq!(display(), LAST);
 // The caller's own end-of-service finish follows; it must add nothing.
 finish_fsd_logs(Console);
 assert_eq!(display(), LAST);
 assert_eq!(*CAPTURE.lock().unwrap(), vec![(SERVER, 2, 1, LAST.to_vec()), (SERVER, 2, 3, b"ended status=0".to_vec())]);
 assert_eq!(closed(), vec![11, 12]);
}
#[test] fn no_ended_child_leaves_the_server_streams_alone() {
 boot(LAST, b"", false, &[]);
 assert_eq!(reap_adopted_orphans(Console, WORKER, u64::MAX), Ok(None));
 assert!(display().is_empty() && closed().is_empty());
 assert_eq!(readers(), [11, 12]);
}
#[test] fn only_fsd_stdout_can_supply_the_age_receipt() {
 let receipt = b"FSD RECOVERY BUDGET AGED\n";
 let carried = || unsafe { (*core::ptr::addr_of!(FSD_BUDGET_AGE))
     .carried(Some(3), restart_budget::SERVED.period) };
 boot(b"", receipt, true, &[]);
 finish_fsd_logs(Console);
 assert_eq!(carried(), Some(3));
 boot(receipt, b"", true, &[ended(SERVER, 7)]);
 assert_eq!(reap_adopted_orphans(Console, WORKER, u64::MAX), Err("file server ended while the worker ran"));
 assert_eq!(carried(), Some(0));
}
fn recover_at_budget() -> MachineAction {
 RECOVERING.store(true, Ordering::Relaxed);
 let mut probe = program::ServedReadyProbe::new();
 probe.push(b"SSH RECOVERY streak=3\n");
 unsafe { SERVED_READY_PROBE = probe; }
 recover_served(Console, "worker failed", Some(1), false);
 MACHINE_ACTION.lock().unwrap().take().expect("recovery made no machine decision")
}
#[test] fn age_queued_after_last_drain_resets_at_spent_budget() {
 boot(b"", b"", false, &[]);
 assert!(drain_fsd_logs(Console,u64::MAX).unwrap());
 // The worker failed before the next supervision pass. A held writer
 // keeps EOF away even after FSD is stopped.
 PIPES.lock().unwrap()[0].0.extend_from_slice(b"FSD RECOVERY BUDGET AGED\n");
 *READ_TICKS.lock().unwrap() = 0;
 assert_eq!(recover_at_budget(), MachineAction::Reset);
 assert!(String::from_utf8(display()).unwrap().contains("streak=0 budget=3"));
 assert!(*READ_TICKS.lock().unwrap() <= 32);
 assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
}
#[test] fn the_reset_reason_survives_a_retired_diagnostic_console() {
 boot(b"", b"", true, &[]);
 DIAGNOSTICS_REFUSED.store(true, Ordering::Relaxed);
 // One failed write retires init's line publication for the whole boot.
 assert!(console_lines::frame(Console, b"earlier line\n").is_err());
 RECOVERING.store(true, Ordering::Relaxed);
 let mut probe = program::ServedReadyProbe::new();
 probe.push(b"SSH RECOVERY streak=0\n");
 unsafe { SERVED_READY_PROBE = probe; }
 recover_served(Console, "worker failed", Some(1), false);
 assert_eq!(MACHINE_ACTION.lock().unwrap().take(), Some(MachineAction::Reset));
 let shown = String::from_utf8(SHOWN_AT_RESET.lock().unwrap().clone()).unwrap();
 assert!(shown.contains("worker failed"), "the console never named the reason: {shown:?}");
 assert!(LOGGED.lock().unwrap().iter().any(|r| r == b"recovery reason=worker failed"),
         "the logger stopped before the reason was recorded");
}
#[test] fn spent_budget_without_age_receipt_stops() {
 boot(b"", b"", true, &[]);
 assert_eq!(recover_at_budget(), MachineAction::Stop(program::SERVED_RECOVERY_BUDGET_STOP_CODE));
 assert!(String::from_utf8(display()).unwrap().contains("reason=recovery_budget_exhausted streak=3"));
}
'''
WINDOW = ['last_line_written_between_drain_and_reap_reaches_console_and_record',
          'both_streams_and_an_unterminated_tail_are_kept',
          'bytes_ahead_of_a_held_open_pipe_are_still_collected',
          'server_then_worker_in_one_pass_drains_once',
          'only_fsd_stdout_can_supply_the_age_receipt']


def build(out, name, arm_source, recovery_source):
    source = out / (name + '.rs')
    source.write_text(ADAPTERS + arm_source + recovery_source + TESTS)
    subprocess.run(['rustc', '--edition=2024', '--test', '-Adead_code', '-Aunused',
                    str(source), '-o', str(out / name)], check=True)
    return subprocess.run([str(out / name), '--test-threads=1', '--skip', 'logd_policy::',
                           '--skip', 'restart_budget::', '--nocapture'],
                          capture_output=True, text=True)


def failures(result):
    return sorted(line.split()[1] for line in result.stdout.splitlines()
                  if line.startswith('test ') and line.endswith('FAILED'))


with tempfile.TemporaryDirectory(prefix='absd-fsd-reap-drain-') as temporary:
    out = args.work.resolve() if args.work else Path(temporary)
    out.mkdir(exist_ok=True, parents=True)
    actual = build(out, 'actual', arm, recovery)
    sys.stdout.write(actual.stdout)
    if actual.returncode != 0:
        sys.stderr.write(actual.stderr)
        raise SystemExit('init file server reap drain: FAILED')
    assert 'test result: ok. 10 passed' in actual.stdout
    control = build(out, 'no_reap_drain', arm.replace(DRAIN, '                let logs: Result<(), &str> = Ok(());\n'), recovery)
    red = failures(control)
    if control.returncode == 0 or red != sorted(WINDOW + ['a_held_open_pipe_costs_a_bounded_wait_and_does_not_stop_recovery']):
        sys.stdout.write(control.stdout)
        raise SystemExit(f'control without the reap-arm drain did not fail as expected: {red}')
    print(f'control without the reap-arm drain: {len(red)} of 7 red, as required')
    assert recovery.count(RECOVERY_DRAIN) == 1
    control = build(out, 'no_recovery_drain', arm, recovery.replace(RECOVERY_DRAIN, '    let logs: Result<(), &str> = Ok(());\n'))
    if (control.returncode != 101
            or failures(control) != ['age_queued_after_last_drain_resets_at_spent_budget']
            or 'left: Stop(20)' not in control.stderr):
        sys.stdout.write(control.stdout)
        sys.stderr.write(control.stderr)
        raise SystemExit('control without the recovery drain did not select stop')
    print('control without the recovery drain: age queued at streak 3 selected stop code 20')
    print('init file server reap drain: PASS')
