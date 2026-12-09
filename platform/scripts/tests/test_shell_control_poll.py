#!/usr/bin/env python3
"""Run the actual Control/supervise bodies with deterministic primitive I/O.

Like test_prompt_mode_ack, this compiles production source with the real wire
decoder. Transport, child status and copy-round results are injected; this is
not a scheduler, kernel-pipe, filesystem-durability or guest timing proof.
The actual Pipeline is explicitly constructed without foreground endpoints;
these cases retain the pre-existing cadence and cancellation contracts.
"""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
source = (ROOT / "src/sh_host.rs").read_text()
control = source[source.index("struct Control {"):source.index("impl Drop for Control {")]
def braced(text, start):
    end = text.index("{", start) + 1
    depth = 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}")
        end += 1
    return end
# Keep the legacy cadence and authpath capture helper. Strict cleanup has its
# own actual-helper/runtime custody fixture and must never run through this shim.
supervision = (source[source.index("fn exit_of("):source.index("fn strict_end_children(")]
               + source[source.index("fn capture_child("):source.index("fn native_observation(")]
               + source[source.index("fn supervise("):braced(source, source.index("fn supervise("))])
shell_source = (ROOT / "sh/src/lib.rs").read_text()
exit_start = shell_source.index("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub enum Exit {")
exit_enum = shell_source[exit_start:braced(shell_source, exit_start)]
fault_source = (ROOT / "sh/src/fault.rs").read_text()
fault_start = fault_source.index("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct Fault {")
fault_struct = fault_source[fault_start:braced(fault_source, fault_start)]
foreground = (ROOT / "src/sh_foreground.rs").read_text().replace(
    "use std::collections::VecDeque;", "use crate::absd_runtime;\nuse std::collections::VecDeque;", 1)
constants = "\n".join(re.findall(r"^const [A-Z_]+: [^\n]+", source, re.M))
harness = r'''
extern crate alloc;
use std::io;
// A traced child's answer (authpath-child-settlement): no events, floor 1,
// and the kernel's end word from round `trace_end` on. Untraced: refused.
mod observation { pub fn read_with_handle(_:u64,word:u64)->Result<[u8;256],i64>{
    let mut s=crate::STATE.lock().unwrap();if !s.trace {return Err(-1001)}
    if ((word&((1<<48)-1))-768)%32!=0 {return Err(-9)}
    let ended=s.round>=s.trace_end;let round=s.round;s.summaries.push((round,ended));
    let mut frame=[0u8;256];
    for (at,value) in [(0,1u64),(1,2),(2,1),(3,0),(4,0),(5,1),(6,ended as u64),(7,1)] {frame[at*8..at*8+8].copy_from_slice(&value.to_le_bytes());}
    Ok(frame)
} }
fn strict_end_children(_: &mut [Option<Child>], _: &mut [Ran], _: &mut Option<()>, _: bool, _: &mut Option<Vec<absd_runtime::authority_trace::Capture>>) -> bool {
    false
}
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::Mutex;
#[path="CONTROL_PATH"] mod control;
#[path="KEY_WIRE_PATH"] mod key_wire;
#[path="KEYBOARD_PATH"] mod sh_keyboard;
mod sh_foreground { FOREGROUND_SOURCE }
use control::{Decoder, Frame};
CONSTANTS
#[derive(Default)]
struct State {
    round: usize, end_round: usize, child_end: usize, child_polls_end: usize, stall: Vec<usize>,
    input: Vec<u8>, arrivals: Vec<(usize, Vec<u8>)>, closed_at: usize,
    info_error: bool, read_error: bool, after_empty: bool,
    reads: Vec<(usize,u64)>, infos: usize, polls: Vec<usize>,
    kills: usize, reaps: usize, finishes: Vec<bool>, finish_error: bool,
    trace: bool, trace_end: usize, summaries: Vec<(usize,bool)>,
}
static STATE: Mutex<State> = Mutex::new(State {
    round:0,end_round:0,child_end:0,child_polls_end:0,stall:Vec::new(),input:Vec::new(),
    arrivals:Vec::new(),closed_at:0,info_error:false,read_error:false,
    after_empty:false,reads:Vec::new(),infos:0,polls:Vec::new(),kills:0,
    reaps:0,finishes:Vec::new(),finish_error:false,
    trace:false,trace_end:0,summaries:Vec::new(),
});
fn reset() {
    *STATE.lock().unwrap_or_else(|p|p.into_inner()) = State {end_round:28, child_end:28, ..State::default()};
    STATE.clear_poison();
}
mod absd_runtime {
    pub fn close(_:u64)->Result<(),i64> {panic!("this cadence fixture has no foreground endpoints")}
    pub fn standard_stream_handles()->(u64,u64) {panic!("this cadence fixture never acquires keys")}
    pub mod foreground {
        pub fn give_next_child()->Result<(u64,u64),i64> {panic!("this cadence fixture never arms an endpoint")}
    }
    pub fn ticks()->u64 { super::STATE.lock().unwrap().round as u64 }
    pub fn sleep_ticks(_:u64) {panic!("this cadence fixture always has a control channel")}
    pub fn write_within(_:u64,b:&[u8],_:u64)->Result<usize,i64>{Ok(b.len())}
    pub fn read_within(_:u64,out:&mut[u8],ticks:u64)->Result<usize,i64> {
        let mut s=super::STATE.lock().unwrap(); let round=s.round;
        s.reads.push((round,ticks));
        if s.read_error {return Err(-5)}
        let n=out.len().min(s.input.len());
        if n>0 {out[..n].copy_from_slice(&s.input[..n]);s.input.drain(..n);return Ok(n)}
        if s.closed_at>0 && round>=s.closed_at {Ok(0)} else {Err(-110)}
    }
    pub mod authority_trace {@AUTHORITY_BODY@}
    pub mod fsd {
        pub fn pipe_info(_:u64)->Result<[u64;4],i64> {
            let mut s=super::super::STATE.lock().unwrap();s.infos+=1;
            if s.info_error {return Err(-9)}
            let n=s.input.len() as u64;
            let writers=u64::from(s.closed_at==0 || s.round<s.closed_at);
            // An event arriving just after an empty observation must be
            // handled at the next bounded check, not lost or spun on.
            if n==0 && s.after_empty {s.after_empty=false;s.input=crate::control::interrupt();}
            Ok([n,1024-n,1,writers])
        }
    }
}
CONTROL_SOURCE
EXIT_ENUM
FAULT_STRUCT
// std::os::absd::process::ExitStatusExt on this Linux host: none of these
// children faults (their statuses carry codes), so fault() is None; the
// Exit::Fault mapping itself is covered by the sh host tests (#231).
struct AbsdStdFault {vector:u64,detail:Option<(u64,u64)>}
impl AbsdStdFault {
    fn vector(&self)->u64 {self.vector}
    fn address(&self)->Option<u64> {self.detail.map(|(a,_)|a)}
    fn error_code(&self)->Option<u64> {self.detail.map(|(_,e)|e)}
    fn pc(&self)->Option<u64> {None}
}
trait AbsdExitStatusExt {fn fault(&self)->Option<AbsdStdFault>;}
impl AbsdExitStatusExt for ExitStatus {
    fn fault(&self)->Option<AbsdStdFault> {assert!(self.code().is_some(),"a fixture child ended without a code");None}
}
struct Ran {exit:io::Result<Exit>,redirect:Option<io::Error>}
struct Child;
impl Child {
    fn try_wait(&mut self)->io::Result<Option<ExitStatus>> {
        let mut s=STATE.lock().unwrap();let round=s.round;s.polls.push(round);
        if round>=s.child_end || (s.child_polls_end>0 && s.polls.len()>=s.child_polls_end) {
            s.reaps+=1;Ok(Some(ExitStatus::from_raw(7<<8)))
        } else {Ok(None)}
    }
    fn kill(&mut self)->io::Result<()> {STATE.lock().unwrap().kills+=1;Ok(())}
    fn wait(&mut self)->io::Result<ExitStatus> {STATE.lock().unwrap().reaps+=1;Ok(ExitStatus::from_raw(0))}
    fn id(&self)->u32 {1}
}
struct Feed;
struct Drain {stage:usize}
impl Drain {
    fn finish(&mut self,sync:bool)->io::Result<()> {
        let mut s=STATE.lock().unwrap();s.finishes.push(sync);
        if s.finish_error {Err(io::Error::other("flush failed"))} else {Ok(())}
    }
}
fn copy_round(feeds:&mut Vec<Feed>,drains:&mut Vec<Drain>,_:&mut[Ran],_:u64)->bool {
    let mut s=STATE.lock().unwrap();s.round+=1;let round=s.round;
    assert!(round<=100,"supervision stopped making bounded progress");
    let mut pending=Vec::new();
    for (at,bytes) in std::mem::take(&mut s.arrivals) {
        if at==round {s.input.extend(bytes)} else {pending.push((at,bytes))}
    }
    s.arrivals=pending;
    if round>=s.end_round {feeds.clear();drains.clear();}
    !s.stall.contains(&round)
}
fn copy_all(_:Vec<Feed>,_:Vec<Drain>,_:&mut[Ran]) {panic!("unexpected unmanaged path")}
SUPERVISION_SOURCE
fn channel()->Control {Control::new((1,2))}
fn without_endpoints<'a>(n:usize,leases:&'a mut sh_keyboard::Counter,requests:&'a mut sh_keyboard::Counter)->sh_foreground::Pipeline<'a> {
    sh_foreground::Pipeline::new((0..n).map(|_|None).collect(),
        vec![sh_keyboard::Route{terminal_input:false,terminal_output:false};n],
        vec![key_wire::Provenance{stdin:key_wire::InputKind::Stream,stdout_terminal:false,stderr_terminal:false};n],
        leases,requests)
}
fn run_with(c:Control,n:usize)->(bool,Vec<Ran>,Control) {
    let mut c=Some(c);let mut children=(0..n).map(|_|Some(Child)).collect::<Vec<_>>();
    let mut results=(0..n).map(|_|Ran{exit:Ok(Exit::Other),redirect:None}).collect::<Vec<_>>();
    let mut leases=sh_keyboard::Counter::new();let mut requests=sh_keyboard::Counter::new();
    let mut foreground=without_endpoints(n,&mut leases,&mut requests);
    let ended=supervise(&mut c,&mut children,vec![],vec![Drain{stage:0}],&mut results,&mut foreground,&mut None);
    assert!(children.iter().all(Option::is_none),"child was not reaped");
    (ended,results,c.unwrap())
}
#[test] fn progressing_copy_skips_empty_control_timeout() {
    reset();let (ended,r,_)=run_with(channel(),1);assert!(!ended);
    assert_eq!(r[0].exit.as_ref().unwrap(),&Exit::Code(7));
    let s=STATE.lock().unwrap();assert_eq!(s.polls,vec![9,18,27,28]);
    assert!(s.reads.is_empty(),"progressing copy incurred empty control reads: {:?}",s.reads);
    assert_eq!(s.reaps,1);assert_eq!(s.kills,0);
}
#[test] fn stalled_round_keeps_blocking_fallback() {
    reset();{let mut s=STATE.lock().unwrap();s.stall=vec![9];s.end_round=10;s.child_end=10;}
    run_with(channel(),1);assert_eq!(STATE.lock().unwrap().reads,vec![(9,1)]);
}
#[test] fn idle_child_keeps_timed_control_wait_and_is_reaped() {
    reset();{let mut s=STATE.lock().unwrap();s.child_end=usize::MAX;s.child_polls_end=3;}
    let mut c=Some(channel());let mut children=vec![Some(Child)];
    let mut results=vec![Ran{exit:Ok(Exit::Other),redirect:None}];
    let mut leases=sh_keyboard::Counter::new();let mut requests=sh_keyboard::Counter::new();
    let mut foreground=without_endpoints(1,&mut leases,&mut requests);
    assert!(!supervise(&mut c,&mut children,vec![],vec![],&mut results,&mut foreground,&mut None));
    assert!(children[0].is_none());assert!(matches!(results[0].exit,Ok(Exit::Code(7))));
    let s=STATE.lock().unwrap();assert_eq!(s.reads,vec![(0,CONTROL_TICKS),(0,CONTROL_TICKS)]);
    assert_eq!(s.infos,0);assert_eq!(s.reaps,1);
}
#[test] fn interrupt_reaps_every_child_and_syncs_accepted_bytes() {
    reset();STATE.lock().unwrap().arrivals.push((1,control::interrupt()));
    let (ended,r,c)=run_with(channel(),2);assert!(!ended);assert!(c.prompt_cancelled);
    assert!(r.iter().all(|r|matches!(r.exit,Ok(Exit::Interrupted))));
    let s=STATE.lock().unwrap();assert_eq!(s.round,9);assert_eq!(s.kills,2);
    assert_eq!(s.reaps,2);assert_eq!(s.finishes,vec![true]);
}
#[test] fn end_and_closed_writer_use_existing_session_cleanup() {
    for eof in [false,true] {
        reset();if eof {STATE.lock().unwrap().closed_at=1;} else {STATE.lock().unwrap().arrivals.push((1,control::end()));}
        assert!(run_with(channel(),1).0);let s=STATE.lock().unwrap();
        assert_eq!(s.round,9);assert_eq!((s.kills,s.reaps),(1,1));assert_eq!(s.finishes,vec![false]);
    }
}
#[test] fn readiness_error_is_control_loss() {
    reset();STATE.lock().unwrap().info_error=true;
    assert!(run_with(channel(),1).0);let s=STATE.lock().unwrap();
    assert_eq!(s.round,9);assert!(s.reads.is_empty());assert_eq!((s.kills,s.reaps),(1,1));
}
#[test] fn ready_read_error_is_control_loss() {
    reset();{let mut s=STATE.lock().unwrap();s.read_error=true;s.input=control::interrupt();}
    assert!(run_with(channel(),1).0);assert_eq!(STATE.lock().unwrap().finishes,vec![false]);
}
#[test] fn buffered_frames_are_decoded_even_when_pipe_is_empty() {
    for end in [false,true] {
        reset();let mut c=channel();c.decoder.push(&[control::reply(0,""),if end {control::end()} else {control::interrupt()}].concat());
        assert_eq!(run_with(c,1).0,end);let s=STATE.lock().unwrap();
        assert_eq!(s.round,18);assert!(s.reads.is_empty());assert_eq!((s.kills,s.reaps),(1,1));
    }
}
#[test] fn fragmented_event_waits_for_its_complete_frame() {
    reset();let frame=control::interrupt();{let mut s=STATE.lock().unwrap();s.arrivals=vec![(1,frame[..1].to_vec()),(10,frame[1..].to_vec())];}
    assert!(!run_with(channel(),1).0);let s=STATE.lock().unwrap();
    assert_eq!(s.round,18);assert_eq!(s.reads,vec![(9,1),(18,1)]);assert_eq!(s.kills,1);
}
#[test] fn end_takes_priority_over_interrupt_in_one_read() {
    reset();STATE.lock().unwrap().input=[control::interrupt(),control::end()].concat();
    let (ended,_,c)=run_with(channel(),1);assert!(ended);assert!(c.prompt_cancelled);
    assert_eq!(STATE.lock().unwrap().finishes,vec![false]);
}
#[test] fn malformed_event_preserves_fail_closed_behavior() {
    reset();STATE.lock().unwrap().input=control::encode(control::MACHINE,b"shutdown").unwrap();
    assert!(run_with(channel(),1).0);assert_eq!(STATE.lock().unwrap().kills,1);
}
#[test] fn child_exit_does_not_abandon_buffered_payload() {
    reset();STATE.lock().unwrap().child_end=9;let (ended,r,_)=run_with(channel(),1);
    assert!(!ended);assert!(matches!(r[0].exit,Ok(Exit::Code(7))));
    let s=STATE.lock().unwrap();assert_eq!(s.round,28);assert_eq!(s.polls,vec![9]);assert_eq!(s.reaps,1);
}
#[test] fn event_after_empty_snapshot_is_seen_at_next_check() {
    reset();STATE.lock().unwrap().after_empty=true;
    assert!(!run_with(channel(),1).0);let s=STATE.lock().unwrap();
    assert_eq!(s.round,18);assert_eq!(s.reads,vec![(18,1)]);assert_eq!(s.kills,1);
}
#[test] fn cancellation_flush_error_remains_a_redirection_failure() {
    reset();{let mut s=STATE.lock().unwrap();s.input=control::interrupt();s.finish_error=true;}
    let (ended,r,_)=run_with(channel(),1);assert!(!ended);assert!(r[0].redirect.is_some());
}
// authpath-child-settlement (review F2): the child's own status says it ended
// at round 9, but the kernel's answer reports the end only from round 18;
// supervise must not reap before a capture read that end.
#[test] fn supervise_reaps_a_traced_child_only_after_its_end() {
    reset();{let mut s=STATE.lock().unwrap();s.trace=true;s.trace_end=18;s.child_end=9;}
    let mut c=Some(channel());let mut children=vec![Some(Child)];
    let mut results=vec![Ran{exit:Ok(Exit::Other),redirect:None}];
    let mut leases=sh_keyboard::Counter::new();let mut requests=sh_keyboard::Counter::new();
    let mut foreground=without_endpoints(1,&mut leases,&mut requests);
    let mut captures=Some(vec![absd_runtime::authority_trace::Capture::new(1)]);
    assert!(!supervise(&mut c,&mut children,vec![],vec![Drain{stage:0}],&mut results,&mut foreground,&mut captures));
    assert!(children[0].is_none());
    let s=STATE.lock().unwrap();
    assert_eq!(s.polls,vec![18],"reaped before the kernel's end was read");
    assert_eq!(s.summaries,vec![(9,false),(18,true)]);
    drop(s);
    assert!(captures.unwrap().remove(0).finish().complete,"an ended, whole answer was not settled");
}
#[test] fn supervised_cleanup_failure_marks_history_incomplete() {
    reset();STATE.lock().unwrap().input=control::interrupt();
    let mut c=Some(channel());let mut children=vec![Some(Child)];
    let mut results=vec![Ran{exit:Ok(Exit::Other),redirect:None}];
    let mut leases=sh_keyboard::Counter::new();let mut requests=sh_keyboard::Counter::new();
    let mut foreground=without_endpoints(1,&mut leases,&mut requests);foreground.use_strict_cleanup();
    let mut captures=Some(vec![absd_runtime::authority_trace::Capture::new(1)]);
    assert!(supervise(&mut c,&mut children,vec![],vec![],&mut results,&mut foreground,&mut captures));
    let observation=captures.unwrap().remove(0).finish();
    assert!(!observation.complete,"supervised cleanup refusal returned complete-empty history");
}
'''.replace("CONTROL_PATH", str(ROOT / "ssh/src/control.rs")).replace(
    "KEY_WIRE_PATH", str(ROOT / "runtime/src/keyboard_wire.rs")).replace(
    "KEYBOARD_PATH", str(ROOT / "src/sh_keyboard.rs")).replace(
    "FOREGROUND_SOURCE", foreground).replace("CONSTANTS", constants).replace("CONTROL_SOURCE", control).replace("SUPERVISION_SOURCE", supervision).replace("EXIT_ENUM", exit_enum).replace("FAULT_STRUCT", fault_struct).replace("@AUTHORITY_BODY@", (ROOT / "runtime/src/authority_trace.rs").read_text().replace("../../target/absd-utils-source/src/authpath.rs", str(ROOT / "target/absd-utils-source/src/authpath.rs")))
reap_guard = "if awaiting_end(captures, index) {\n                running = true;"
assert harness.count(reap_guard) == 1
for name, content, expected, named in [
        ("production", harness, 0, None),
        ("default-complete", harness.replace("self.observation.complete = self.settled && self.observed_complete;", "self.observation.complete = true;", 1), 101,
         "supervised_cleanup_failure_marks_history_incomplete"),
        ("supervise-reap-before-end", harness.replace(reap_guard, "if false && awaiting_end(captures, index) {\n                running = true;", 1), 101,
         "supervise_reaps_a_traced_child_only_after_its_end")]:
    with tempfile.TemporaryDirectory(prefix="absd-control-poll-") as temp:
        src = Path(temp) / "test.rs"
        binary = Path(temp) / "test"
        src.write_text(content)
        subprocess.run(["rustc", "--edition=2024", "--test", "-Adead_code", str(src), "-o", str(binary)], check=True)
        result = subprocess.run([str(binary), "--test-threads=1"], capture_output=True, text=True)
        if result.returncode != expected:
            raise RuntimeError(f"{name}: unexpected exit {result.returncode}\n{result.stdout}{result.stderr}")
        if expected and f"test {named} ... FAILED" not in result.stdout:
            raise RuntimeError(f"{name}: {named} did not fail")
        print(("RED " if expected else "GREEN ") + name)
print("SHELL CONTROL POLL: actual control/decoder/supervision and production Capture regression checks passed")
