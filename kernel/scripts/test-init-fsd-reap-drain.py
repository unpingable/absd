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
DRAIN = '                let logs = finish_fsd_logs(console);\n'
assert arm.count(DRAIN) == 1, 'the file server reap arm no longer drains by this exact call'

ADAPTERS = ('#[path=' + json.dumps(str(ROOT / 'abi/src/restart_budget.rs'))
            + '] mod restart_budget;\n'
            + 'static mut FSD_BUDGET_AGE: restart_budget::ServedAge = restart_budget::ServedAge::new();\n'
            + path_mod('logd_policy')) + path_mod('console_lines') + path_mod('service_append') + r'''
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
static PIPES: Mutex<[(Vec<u8>, bool); 3]> = Mutex::new([(Vec::new(), true), (Vec::new(), true), (Vec::new(), true)]);
static READ_TICKS: Mutex<u64> = Mutex::new(0);
static NOW: Mutex<u64> = Mutex::new(0);
static PIPE_COST: Mutex<u64> = Mutex::new(0);
static PIPE_READS: Mutex<u64> = Mutex::new(0);
static EXACT_COST: Mutex<u64> = Mutex::new(1);
static LOGD_OUTPUT_COST: Mutex<u64> = Mutex::new(0);
static KILLED: Mutex<bool> = Mutex::new(false);
fn time() -> u64 { *NOW.lock().unwrap() }
#[derive(Debug, PartialEq, Eq)]
enum ServedEndFailure { FileServerTimeout, FileServerWait, WorkerStream, FileServerLogDeadline, FileServerStatus }
fn served() -> bool { false }
#[derive(Clone, Copy)] pub struct Console;
impl Console {
 fn raw(self) -> u64 { 9 }
 fn write_str(self, text: &str) -> Result<(), ()> { self.write_once(text.as_bytes()).map(|_| ()) }
 fn write_diagnostic(self, bytes: &[u8]) -> Result<usize, ()> { self.write_once(bytes) }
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
fn wait_timeout(child: Option<Child>, ticks: u64) -> Result<Outcome, Error> {
 assert!(ticks > 0);
 if child.is_some() && *KILLED.lock().unwrap() {
  assert_eq!(ticks, 1000);
  return Ok(Outcome::Killed);
 }
 *NOW.lock().unwrap() += *EXACT_COST.lock().unwrap();
 WAITS.lock().unwrap().pop_front().map(|result| result.outcome).ok_or(Error::NoChild)
}
fn kill(_: Child) -> Result<(), Error> { *KILLED.lock().unwrap() = true; Ok(()) }
fn wait_any_timeout(ticks: u64) -> Result<WaitResult, Error> {
 assert_eq!(ticks, 1);
 *NOW.lock().unwrap() += 1;
 WAITS.lock().unwrap().pop_front().ok_or(Error::Timeout)
}
struct PipeInfo { available: u64, writers: u64 }
struct Pipe(usize);
impl Pipe {
 fn info(&self) -> Result<PipeInfo, Error> {
  let pipes = PIPES.lock().unwrap();
  let (data, closed) = &pipes[self.0];
  Ok(PipeInfo { available: data.len() as u64, writers: u64::from(!*closed) })
 }
 fn from_raw(handle: u64) -> Self { assert!((11..=13).contains(&handle), "read of a closed reader"); Self(handle as usize - 11) }
 fn read_timeout(&self, bytes: &mut [u8], ticks: u64) -> Result<usize, Error> {
  assert_eq!(ticks, 1);
  *PIPE_READS.lock().unwrap() += 1;
  *NOW.lock().unwrap() += *PIPE_COST.lock().unwrap();
  assert!(!CLOSED.lock().unwrap().contains(&(self.0 as u64 + 11)), "read after close");
  let mut pipes = PIPES.lock().unwrap();
  let (data, writers_closed) = &mut pipes[self.0];
  if data.is_empty() && !*writers_closed {
   *READ_TICKS.lock().unwrap() += ticks;
   *NOW.lock().unwrap() += ticks + 1;
   return Err(Error::Timeout);
  }
  let n = data.len().min(bytes.len()); bytes[..n].copy_from_slice(&data[..n]);
  data.drain(..n); Ok(n)
 }
}
fn close(handle: u64) -> Result<(), ()> { CLOSED.lock().unwrap().push(handle); Ok(()) }
mod transport {
 use super::*;
 use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
 static HANDLE: AtomicU64 = AtomicU64::new(0);
 static PID: AtomicU64 = AtomicU64::new(0);
 static COMMANDS: AtomicU64 = AtomicU64::new(0);
 static EVENTS: AtomicU64 = AtomicU64::new(0);
 static OUTPUT: AtomicU64 = AtomicU64::new(0);
 static CELL: AtomicU64 = AtomicU64::new(0);
 pub fn start() {
     HANDLE.store(44, Relaxed);
     PID.store(4, Relaxed);
     OUTPUT.store(13, Relaxed);
 }
 @TRANSPORT@
}
mod absd_user { pub mod broker { @DECISION@ } pub mod kernel_log {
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
static mut LOGD_CHANNEL: (u64, u64) = (0, 0);
static mut LOGD_CELL: u64 = 0;
fn logd_stop_request() {}
fn logd_output(_: Console) { *NOW.lock().unwrap() += *LOGD_OUTPUT_COST.lock().unwrap(); }
fn logd_release_streams(_: Console) {}
fn logd_ended(_: Console, _: u64, _: i64) { panic!("no logger in this fixture") }
fn service_control_ended(_: Console, _: u64, _: Outcome) { panic!("no logger in this fixture") }
static mut SERVICE_APPEND_REFUSALS: service_append::Refusals = service_append::Refusals::new();
static mut FSD_SERVER_PID: u64 = 0;
static mut FSD_SERVER_HANDLE: u64 = 0;
static mut FSD_SERVER_OUTCOME: Option<i64> = None;
'''
transport = (ROOT / 'user/src/transport.rs').read_text()
ADAPTERS = ADAPTERS.replace('@TRANSPORT@', ''.join(item(transport, name) for name in
                            ('pub fn pid(', 'pub fn skip_empty(', 'fn output(', 'fn retire(', 'fn release(', 'pub fn reaped(')))
broker = (ROOT / 'user/src/broker.rs').read_text()
ADAPTERS = ADAPTERS.replace('@DECISION@', item(broker, 'pub enum ServedWait') + item(broker, 'pub fn served_wait('))
for marker in ('pub struct LineBuffer', 'impl LineBuffer', 'impl core::fmt::Write for LineBuffer'):
    ADAPTERS += item(user, marker)
for marker in ('static mut FSD_LOG_READERS', 'static mut FSD_SERIAL_FAILED'):
    start = init.index(marker)
    ADAPTERS += init[start:init.index('\n', start) + 1]
for marker in ('fn service_record(', 'fn service_outcome(', 'fn external_line(', 'fn outcome_status(',
               'fn no_live_descendant(', 'fn logd_finish(',
               'fn remaining_wait(', 'fn wait_file_server(', 'fn fsd_boot(', 'fn drain_fsd_logs(', 'fn finish_fsd_logs('):
    ADAPTERS += item(init, marker)

# Exercise the legacy caller's actual deadline argument without starting the
# unrelated workload and file server. The fake clock supplies their remainder.
durable = item(init, 'fn run_durable_fsd(')
legacy_reap = next(line for line in durable.splitlines() if 'no_live_descendant(' in line)
assert 'let stop_deadline = fsd_stop_deadline();' in durable
ADAPTERS += ('fn legacy_reap(stop_deadline: u64) -> Result<(), &\'static str> {\n'
             '    let failure = |step| step;\n' + legacy_reap + '\n    Ok(())\n}\n')

# Isolate both post-wait decisions with a known successful exact reap.
served_end = item(init, 'fn end_served(')
start = '    let logs = finish_fsd_logs(console);'
ADAPTERS += r'''
fn durable_finish(console: Console, server_pid: u64, server_status: i64) -> Result<(), &'static str> {
    let failure = |step: &'static str| step;
''' + durable[durable.index(start):durable.index('    let outcome = outcome.map_err', durable.index(start))] + r'''
    Ok(())
}
fn served_finish(console: Console, server_pid: u64, server_status: i64) -> Option<ServedEndFailure> {
    let server_failure = None;
''' + served_end[served_end.index(start):served_end.index('    if let Some(failure) = server_failure')] + r'''
    server_failure
}
'''

TESTS = r'''
const LAST: &[u8] = b"FSD QUALIFICATION EXIT status=7\n";
fn boot(stdout: &[u8], stderr: &[u8], writers_closed: bool, waits: &[WaitResult]) {
 console_lines::reset();
 DISPLAY.lock().unwrap().clear(); CAPTURE.lock().unwrap().clear(); CLOSED.lock().unwrap().clear();
 *PIPES.lock().unwrap() = [(stdout.to_vec(), writers_closed), (stderr.to_vec(), writers_closed), (Vec::new(), true)];
 *READ_TICKS.lock().unwrap() = 0; *NOW.lock().unwrap() = 0;
 *PIPE_COST.lock().unwrap() = 0; *PIPE_READS.lock().unwrap() = 0;
 *EXACT_COST.lock().unwrap() = 1; *LOGD_OUTPUT_COST.lock().unwrap() = 0;
 *KILLED.lock().unwrap() = false;
 *WAITS.lock().unwrap() = waits.iter().copied().collect();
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
 assert_eq!(drain_fsd_logs(Console, u64::MAX), Ok(true));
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
 assert_eq!(finish_fsd_logs(Console), Ok(()));
 assert_eq!(display(), LAST);
 assert_eq!(*CAPTURE.lock().unwrap(), vec![(SERVER, 2, 1, LAST.to_vec()), (SERVER, 2, 3, b"ended status=0".to_vec())]);
 assert_eq!(closed(), vec![11, 12]);
}
#[test] fn transport_outcome_leaves_worker_logger_and_file_server_live() {
 for status in [0,98,103] {
  transport::start();
  boot(LAST, b"", false, &[ended(transport::pid(), status)]);
  assert!(!transport::skip_empty(11)); // queued
  assert!(transport::skip_empty(12)); // empty with a writer
  assert!(!transport::skip_empty(13)); // EOF
  // More than one service record, written between the last poll and reap.
  let crash = [b'x'; 700];
  PIPES.lock().unwrap()[2] = (crash.to_vec(), true);
  unsafe { LOGD_CHILD=55; LOGD_PID=5; }
  assert_eq!(reap_adopted_orphans(Console, WORKER, u64::MAX), Ok(None));
  assert_eq!(transport::pid(), 0);
  assert!(!transport::skip_empty(12)); // normal drain after retirement
  let records = CAPTURE.lock().unwrap().clone();
  assert!(records.iter().all(|r| (r.0, r.1, r.2) == (4, 1, 2)));
  assert_eq!(records.into_iter().flat_map(|r| r.3).collect::<Vec<_>>(), crash);
  assert_eq!(unsafe { (LOGD_CHILD,LOGD_PID,FSD_SERVER_HANDLE,FSD_SERVER_PID,FSD_SERVER_OUTCOME) },(55,5,77,SERVER,None));
  assert_eq!(readers(),[11,12]);
  // Only Watch can decide whether this was a requested stop.
  assert!(display().is_empty());
  assert_eq!(closed(), [13]);
 }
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
 finish_fsd_logs(Console).unwrap();
 assert_eq!(carried(), Some(3));
 boot(receipt, b"", true, &[ended(SERVER, 7)]);
 assert_eq!(reap_adopted_orphans(Console, WORKER, 1000), Err("file server ended while the worker ran"));
 assert_eq!(carried(), Some(0));
}

#[test] fn stop_budget_covers_each_log_read_before_reaping() {
 boot(b"", b"", false, &[ended(SERVER, 0)]);
 assert_eq!(wait_file_server(Console, SERVER, 2), Err(ServedEndFailure::FileServerTimeout));
 assert_eq!(time(), 2);
 assert_eq!(WAITS.lock().unwrap().front().unwrap().pid, SERVER);
}
#[test] fn stop_budget_stops_a_stream_of_unrelated_reaps() {
 boot(b"", b"", true, &[ended(4, 0), ended(5, 0), ended(SERVER, 0)]);
 assert_eq!(wait_file_server(Console, SERVER, 3), Err(ServedEndFailure::FileServerTimeout));
 assert_eq!(time(), 2);
 assert_eq!(WAITS.lock().unwrap().front().unwrap().pid, SERVER);
}
#[test] fn orphan_sweep_leaves_later_reaps_for_the_next_turn() {
 boot(b"", b"", true, &[ended(4, 0), ended(5, 0), ended(WORKER, 0)]);
 assert_eq!(reap_adopted_orphans(Console, WORKER, 3), Ok(None));
 assert_eq!(reap_adopted_orphans(Console, WORKER, 10), Ok(Some(Outcome::Exited(0))));
}
#[test] fn legacy_descendant_reaps_spend_the_fsd_stop_window() {
 boot(b"", b"", true, &[ended(4, 0), ended(5, 0), ended(6, 0)]);
 assert_eq!(legacy_reap(3), Err("external workload deadline"));
 assert_eq!(time(), 2);
 assert_eq!(WAITS.lock().unwrap().front().unwrap().pid, 6);
}
#[test] fn late_nochild_does_not_clear_legacy_descendants() {
 boot(b"", b"", true, &[]);
 assert_eq!(legacy_reap(2), Ok(()));
 *EXACT_COST.lock().unwrap() = 3;
 assert_eq!(legacy_reap(3), Err("external workload deadline"));
}
#[test] fn logd_pump_cannot_start_fsd_io_when_shutdown_budget_is_spent() {
 boot(b"", b"", false, &[]);
 unsafe { LOGD_CHILD = 10; LOGD_PID = 10; }
 *LOGD_OUTPUT_COST.lock().unwrap() = 1999;
 assert_eq!(logd_finish(Console), Err("logd shutdown deadline"));
 assert_eq!(*PIPE_READS.lock().unwrap(), 0);
 assert!(*KILLED.lock().unwrap());
 assert_eq!(unsafe { LOGD_CHILD }, 0);
}
#[test] fn logd_late_reap_cleans_up_but_reports_failure() {
 boot(b"", b"", true, &[ended(10, 0)]);
 unsafe { LOGD_CHILD = 10; LOGD_PID = 10; }
 *EXACT_COST.lock().unwrap() = 2001;
 assert_eq!(logd_finish(Console), Err("logd shutdown deadline"));
 assert!(!*KILLED.lock().unwrap());
 assert_eq!(unsafe { LOGD_CHILD }, 0);
}
#[test] fn orphan_expiry_keeps_the_reaped_outcome() {
 boot(LAST, b"", true, &[ended(SERVER, 0), ended(WORKER, 0)]);
 *PIPE_COST.lock().unwrap() = 63;
 assert_eq!(reap_adopted_orphans(Console, WORKER, u64::MAX), Err("file server log drain deadline"));
 assert_eq!(unsafe { (FSD_SERVER_HANDLE, FSD_SERVER_OUTCOME) }, (0, Some(0)));
 assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
 assert_eq!(WAITS.lock().unwrap().front().unwrap().pid, WORKER);
}
#[test] fn durable_finish_propagates_expiry() {
 for cost in [0, 63] {
  boot(LAST, b"", true, &[]);
  *PIPE_COST.lock().unwrap() = cost;
  assert_eq!(durable_finish(Console, SERVER, 0),
             if cost == 0 { Ok(()) } else { Err("file server log drain deadline") });
  assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
  assert_eq!(CAPTURE.lock().unwrap().last().unwrap().3, b"ended status=0");
 }
}
#[test] fn served_finish_propagates_expiry() {
 for cost in [0, 63] {
  boot(LAST, b"", true, &[]);
  *PIPE_COST.lock().unwrap() = cost;
  assert_eq!(served_finish(Console, SERVER, 0),
             (cost != 0).then_some(ServedEndFailure::FileServerLogDeadline));
  assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
  assert_eq!(CAPTURE.lock().unwrap().last().unwrap().3, b"ended status=0");
 }
}
#[test] fn final_log_drain_shares_time_between_streams_and_closes_on_expiry() {
 boot(b"stdout\n", b"stderr\n", true, &[]);
 *PIPE_COST.lock().unwrap() = 63;
 assert_eq!(finish_fsd_logs(Console), Err("file server log drain deadline"));
 assert_eq!(*PIPE_READS.lock().unwrap(), 1);
 assert_eq!(display(), b"stdout\n");
 assert_eq!((readers(), closed()), ([0, 0], vec![11, 12]));
}
'''
WINDOW = ['last_line_written_between_drain_and_reap_reaches_console_and_record',
          'both_streams_and_an_unterminated_tail_are_kept',
          'bytes_ahead_of_a_held_open_pipe_are_still_collected',
          'server_then_worker_in_one_pass_drains_once',
          'only_fsd_stdout_can_supply_the_age_receipt']


NEW_CONTROLS = {
    'orphan_expiry_keeps_the_reaped_outcome': ('                logs?;', '                let _ = logs;'),
    'durable_finish_propagates_expiry': ('logs.map_err(failure)?;', 'let _ = logs;'),
    'served_finish_propagates_expiry': (
        'None if logs.is_err() => Some(ServedEndFailure::FileServerLogDeadline),', ''),
    'legacy_descendant_reaps_spend_the_fsd_stop_window': (
        'no_live_descendant(stop_deadline)', 'no_live_descendant(u64::MAX)'),
    'late_nochild_does_not_clear_legacy_descendants': (
        'Err(Error::NoChild) if time() <= deadline => return Ok(()),',
        'Err(Error::NoChild) => return Ok(()),'),
    'logd_pump_cannot_start_fsd_io_when_shutdown_budget_is_spent': (
        '                drain_fsd_logs(console, deadline)?;', '                drain_fsd_logs(console, u64::MAX)?;'),
    'logd_late_reap_cleans_up_but_reports_failure': (
        '                    if time() > deadline {', '                    if false {'),
    'final_log_drain_shares_time_between_streams_and_closes_on_expiry': (
        'if drain_fsd_logs(console, deadline).is_err()', 'if drain_fsd_logs(console, u64::MAX).is_err()'),
}


def build(out, name, arm_source, adapters=ADAPTERS, only=None):
    source = out / (name + '.rs')
    source.write_text(adapters + arm_source + TESTS)
    subprocess.run(['rustc', '--edition=2024', '--test', '--cfg', 'absd_transport', '-Adead_code', '-Aunused',
                    str(source), '-o', str(out / name)], check=True)
    command = [str(out / name), '--test-threads=1', '--skip', 'logd_policy::', '--skip', 'restart_budget::']
    if only is not None:
        command += ['--exact', only]
    elif name == 'no_deadline':
        # The three historical probes below have their own broad control.
        # Keep these failures separate from the new narrowly dropped hops.
        for test in NEW_CONTROLS:
            command += ['--skip', test]
    return subprocess.run(command, capture_output=True, text=True, timeout=15)


with tempfile.TemporaryDirectory(prefix='absd-fsd-reap-drain-') as temporary:
    out = args.work.resolve() if args.work else Path(temporary)
    out.mkdir(exist_ok=True, parents=True)
    actual = build(out, 'actual', arm)
    sys.stdout.write(actual.stdout)
    if actual.returncode != 0:
        sys.stderr.write(actual.stderr)
        raise SystemExit('init file server reap drain: FAILED')
    if f'test result: ok. {11 + len(NEW_CONTROLS)} passed' not in actual.stdout:
        raise SystemExit('expected all reap tests to run')
    control = build(out, 'control', arm.replace(DRAIN, '                let logs = Ok(());\n'))
    red = sorted(line.split()[1] for line in control.stdout.splitlines()
                 if line.startswith('test ') and line.endswith('FAILED'))
    if control.returncode == 0 or red != sorted(WINDOW + ['orphan_expiry_keeps_the_reaped_outcome', 'a_held_open_pipe_costs_a_bounded_wait_and_does_not_stop_recovery']):
        sys.stdout.write(control.stdout)
        raise SystemExit(f'control without the reap-arm drain did not fail as expected: {red}')
    print(f'control without the reap-arm drain: {len(red)} red, as required')
    unbounded_wait = 'deadline.saturating_sub(time()).saturating_sub(1).min(cap)'
    if ADAPTERS.count(unbounded_wait) != 1:
        raise SystemExit('deadline control must replace exactly one expression')
    control = build(out, 'no_deadline', arm, ADAPTERS.replace(unbounded_wait, 'cap'))
    red = sorted(line.split()[1] for line in control.stdout.splitlines()
                 if line.startswith('test ') and line.endswith('FAILED'))
    if control.returncode == 0 or red != [
        'orphan_sweep_leaves_later_reaps_for_the_next_turn',
        'stop_budget_covers_each_log_read_before_reaping',
        'stop_budget_stops_a_stream_of_unrelated_reaps',
    ]:
        sys.stdout.write(control.stdout)
        raise SystemExit(f'control without the shared deadline did not fail as expected: {red}')
    print(f'control without the shared deadline: {len(red)} red, as required')
    for name, (old, new) in NEW_CONTROLS.items():
        if ADAPTERS.count(old) + arm.count(old) != 1:
            raise SystemExit(f'{name}: control must replace exactly one expression')
        control = build(out, name, arm.replace(old, new), ADAPTERS.replace(old, new), only=name)
        if control.returncode == 0 or f'test {name} ... FAILED' not in control.stdout:
            raise SystemExit(f'{name}: expected a failing assertion\n{control.stdout}{control.stderr}')
        print(f'{name}: single-loss control failed as required')
    print('init file server reap drain: PASS')
