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
# Keep the legacy cadence and authpath capture helper. The separate cleanup
# fixture exercises the actual end-intent submission and reaping helpers.
exit_of = source.index("fn exit_of(")
supervision = (source[exit_of:braced(source, exit_of)] + "\n"
               + source[source.index("fn capture_child("):source.index("fn native_observation(")]
               + source[source.index("struct PkgControl {"):source.index("pub struct Absd {")]
               + source[source.index("fn forced_exit("):braced(source, source.index("fn forced_exit("))]
               + source[source.index("fn retire_pkg_controls("):braced(source, source.index("fn retire_pkg_controls("))]
               + source[source.index("fn supervise("):braced(source, source.index("fn supervise("))])
supervision = supervision.replace('#[path = "sh_prompt.rs"]', f'#[path = "{ROOT / "src/sh_prompt.rs"}"]')
shell_source = (ROOT / "sh/src/lib.rs").read_text()
disposition_start = shell_source.index("#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]\npub enum InterruptDisposition")
control = shell_source[disposition_start:braced(shell_source, disposition_start)] + "\n" + control
resolve_start = shell_source.index("pub fn resolve(")
resolve = shell_source[resolve_start:braced(shell_source, resolve_start)]
kernel_start = source.index("fn kernel_error(")
kernel_end = braced(source, source.index("fn kernel_result<"))
kernel_io = source[kernel_start:kernel_end]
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
use std::{collections::BTreeMap, io::{self, Read}};
#[path="COMPLETION_PATH"] mod completion;
#[path="LOOKUP_PATH"] mod path_completion;
#[path="ANSWER_PATH"] mod prompt_completion;
RESOLVE_SOURCE
KERNEL_IO
struct Background;
fn advance_background(jobs: &mut BTreeMap<u32, Background>) -> io::Result<bool> {
    assert!(jobs.is_empty(), "this fixture does not own background jobs");
    Ok(false)
}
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
fn submit_end_children(_: &mut [Option<Child>], _: &mut [Ran], _: &Option<()>) -> bool {
    false
}
fn reap_ended_children(_: &mut [Option<Child>], _: &mut [Ran], _: &mut Option<()>, _: bool, _: &mut Option<Vec<absd_runtime::authority_trace::Capture>>) -> bool {
    panic!("refused end intents must prevent reaping")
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
    prompt_bytes: Option<u64>, prompt_answers: Vec<u8>,
}
static STATE: Mutex<State> = Mutex::new(State {
    round:0,end_round:0,child_end:0,child_polls_end:0,stall:Vec::new(),input:Vec::new(),
    arrivals:Vec::new(),closed_at:0,info_error:false,read_error:false,
    after_empty:false,reads:Vec::new(),infos:0,polls:Vec::new(),kills:0,
    reaps:0,finishes:Vec::new(),finish_error:false,
    trace:false,trace_end:0,summaries:Vec::new(),
    prompt_bytes:None,prompt_answers:Vec::new(),
});
fn reset() {
    *STATE.lock().unwrap_or_else(|p|p.into_inner()) = State {end_round:28, child_end:28, ..State::default()};
    STATE.clear_poison();
}
mod absd_runtime {
    pub fn close(handle:u64)->Result<(),i64> {
        assert!(matches!(handle,101|102),"unexpected fixture endpoint");Ok(())
    }
    pub fn standard_stream_handles()->(u64,u64) {panic!("this cadence fixture never acquires keys")}
    pub mod child_endpoints {
        pub struct Ticket<const N:usize>;
        pub struct Parents<const N:usize>;
        impl<const N:usize> Ticket<N> { pub fn finish(self)->Result<Parents<N>,i64>{panic!("this cadence fixture never materializes an endpoint")} }
        impl<const N:usize> Parents<N> { pub fn into_pairs(self)->([(u64,u64);N],usize){panic!("this cadence fixture never materializes an endpoint")} }
    }
    pub mod process { pub fn account_mode()->Result<bool,i64>{Ok(false)} }
    pub mod foreground {
        pub fn give_next_child()->Result<(u64,u64),i64> {panic!("this cadence fixture never arms an endpoint")}
        pub fn arm_next_child()->Result<super::child_endpoints::Ticket<1>,i64> {panic!("this cadence fixture never arms an endpoint")}
    }
    pub mod graphics {
        pub enum Stop { Revoked }
        impl Stop { pub const fn status(self) -> i32 { 130 } }
        pub struct Reservation;
        impl Reservation {
            pub fn activate(&self,_:u64)->Result<(),i64>{panic!("this cadence fixture never activates a display")}
            pub fn revoke(self)->Result<(),i64>{panic!("this cadence fixture never grants a display")}
            pub fn revoke_with_input(self,_:u64)->Result<(),i64>{panic!("this cadence fixture never grants a display")}
        }
    }
    pub fn ticks()->u64 { super::STATE.lock().unwrap().round as u64 }
    pub fn sleep_ticks(ticks:u64) {
        let mut s=super::STATE.lock().unwrap();
        assert!(s.trace,"untraced supervision must use the control channel");
        s.round+=ticks as usize;
        assert!(s.round<=100,"interrupted package settlement stopped making progress");
    }
    pub fn write_within(handle:u64,b:&[u8],_:u64)->Result<usize,i64>{
        let mut s=super::STATE.lock().unwrap();
        if s.prompt_bytes.is_some() {
            assert_eq!(handle, 2, "completion must use the request pipe");
            let count=b.len().min(3);
            s.prompt_answers.extend_from_slice(&b[..count]);
            Ok(count)
        } else { Ok(b.len()) }
    }
    pub fn wait_readable(handles: &[u64], _: u64) -> Result<u64, i64> {
        assert_eq!(handles, [3, 1]);
        assert!(super::STATE.lock().unwrap().input.is_empty());
        Ok(1)
    }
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
        pub fn pipe_info(handle:u64)->Result<[u64;4],i64> {
            let mut s=super::super::STATE.lock().unwrap();s.infos+=1;
            if handle==3 && let Some(bytes)=s.prompt_bytes { return Ok([bytes, 0, 1, 1]); }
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
    let ended=supervise(&mut c,&mut children,(vec![],vec![Drain{stage:0}]),&mut results,&mut foreground,&mut (0..n).map(|_| None).collect::<Vec<_>>(),&mut None,&mut BTreeMap::new());
    assert!(children.iter().all(Option::is_none),"child was not reaped");
    (ended,results,c.unwrap())
}
#[test] fn prompt_query_replies_on_control_without_touching_command_bytes() {
    reset();
    let directory = std::env::current_exe().unwrap().parent().unwrap().join("bin");
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("r2-prompt-command"), b"").unwrap();
    let query = completion::Query { id: 17, prefix: "r2-prompt-c".into() };
    let command = b"echo keep\n";
    {
        let mut s = STATE.lock().unwrap();
        s.input = control::encode(control::PATH_QUERY, &query.encode()).unwrap();
        s.prompt_bytes = Some(command.len() as u64);
    }
    let mut control = channel();
    let mut stdin = io::Cursor::new(command);
    let mut background = BTreeMap::new();
    let mut reader = PromptRead {
        input: &mut stdin,
        control: Some(&mut control),
        stdin: 3,
        cwd: "/",
        home: "/",
        search_path: directory.to_str().unwrap(),
        complete: true,
        available: 0,
        background: &mut background,
    };
    let mut bytes = [0; 256];
    let size = reader.read(&mut bytes).unwrap();
    assert_eq!(&bytes[..size], command);
    let mut answers = Decoder::new(control::REQUESTS);
    answers.push(&STATE.lock().unwrap().prompt_answers);
    let Some(Frame::PathAnswer(payload)) = answers.next().unwrap() else {
        panic!("shell did not deliver a whole completion answer");
    };
    assert_eq!(completion::Answer::decode(&payload), Some(completion::Answer {
        id: query.id,
        matches: completion::Matches::Unique { start: 0, word: "r2-prompt-command".into() },
    }));
    assert!(answers.next().unwrap().is_none());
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
    assert!(!supervise(&mut c,&mut children,(vec![],vec![]),&mut results,&mut foreground,&mut [None],&mut None,&mut BTreeMap::new()));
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
    assert!(!supervise(&mut c,&mut children,(vec![],vec![Drain{stage:0}]),&mut results,&mut foreground,&mut [None],&mut captures,&mut BTreeMap::new()));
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
    assert!(supervise(&mut c,&mut children,(vec![],vec![]),&mut results,&mut foreground,&mut [None],&mut captures,&mut BTreeMap::new()));
    let observation=captures.unwrap().remove(0).finish();
    assert!(!observation.complete,"supervised cleanup refusal returned complete-empty history");
}
#[test] fn interrupted_package_is_reaped_after_its_trace_end() {
    reset();
    {
        let mut s=STATE.lock().unwrap();
        s.trace=true;s.trace_end=5;s.child_end=2;s.input=control::interrupt();
    }
    let mut c=Some(channel());let mut children=vec![Some(Child)];
    let mut results=vec![Ran{exit:Ok(Exit::Other),redirect:None}];
    let mut leases=sh_keyboard::Counter::new();let mut requests=sh_keyboard::Counter::new();
    let mut foreground=without_endpoints(1,&mut leases,&mut requests);
    let mut captures=Some(vec![absd_runtime::authority_trace::Capture::new(1)]);
    let mut controls=[Some(PkgControl{events:101,requests:102})];
    assert!(!supervise(&mut c,&mut children,(vec![],vec![]),&mut results,&mut foreground,&mut controls,&mut captures,&mut BTreeMap::new()));
    assert!(children[0].is_none() && controls[0].is_none());
    assert!(matches!(results[0].exit,Ok(Exit::Interrupted)));
    let s=STATE.lock().unwrap();
    assert_eq!(s.polls.last(),Some(&5),"reaped the package before settling its trace");
    drop(s);
    assert!(captures.unwrap().remove(0).finish().complete);
}
'''.replace("COMPLETION_PATH", str(ROOT / "ssh/terminal/src/completion.rs")).replace(
    "LOOKUP_PATH", str(ROOT / "sh/src/path_completion.rs")).replace(
    "ANSWER_PATH", str(ROOT / "src/sh_prompt_completion.rs")).replace(
    "RESOLVE_SOURCE", resolve).replace("KERNEL_IO", kernel_io).replace(
    "CONTROL_PATH", str(ROOT / "served-core/src/control.rs")).replace(
    "KEY_WIRE_PATH", str(ROOT / "runtime/src/keyboard_wire.rs")).replace(
    "KEYBOARD_PATH", str(ROOT / "src/sh_keyboard.rs")).replace(
    "FOREGROUND_SOURCE", foreground).replace("CONSTANTS", constants).replace("CONTROL_SOURCE", control).replace("SUPERVISION_SOURCE", supervision).replace("EXIT_ENUM", exit_enum).replace("FAULT_STRUCT", fault_struct).replace("@AUTHORITY_BODY@", (ROOT / "runtime/src/authority_trace.rs").read_text().replace("../../target/absd-utils-source/src/authpath.rs", str(ROOT / "target/absd-utils-source/src/authpath.rs")))
reap_guard = "if awaiting_end(captures, index) {\n                running = true;"
assert harness.count(reap_guard) == 1
reply_guard = "control.completion.take().filter(|_| self.complete)"
assert harness.count(reply_guard) == 1
for name, content, expected, named in [
        ("production", harness, 0, None),
        ("drop-prompt-reply", harness.replace(reply_guard, "control.completion.take().filter(|_| false)", 1), 101,
         "prompt_query_replies_on_control_without_touching_command_bytes"),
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
