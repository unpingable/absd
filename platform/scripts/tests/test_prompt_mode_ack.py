#!/usr/bin/env python3
"""Exercise actual shell Control/prompt and SSH shell-request reader bodies.

The current production structs and constructors are consumed, with deterministic
primitive transport and the actual shared wire codecs. No foreground endpoint
is armed here; endpoint/pipeline behavior belongs to the foreground controls.
"""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
ROOT=Path(__file__).resolve().parents[2]
source=(ROOT/'src/sh_host.rs').read_text()
def item(text, marker):
    start=text.index(marker);end=text.index('{',start)+1;depth=1
    while depth:
        depth += (text[end]=='{') - (text[end]=='}');end+=1
    return text[start:end]
server_source=(ROOT/'served/src/absd.rs').read_text()
reader=item(server_source,'    fn read_request(&mut self, now: Instant)')
server_control=item(server_source,'struct Control {')
server_control_impl=item(server_source,'impl Control {')
server_constructor=item(server_control_impl,'    fn new(')
absd_struct=item(source,'pub struct Absd {')
absd_constructor=item(item(source,'impl Absd {'),'    pub fn new(')
foreground_source=(ROOT/'src/sh_foreground.rs').read_text()
foreground_codecs='\n'.join(item(foreground_source, marker) for marker in (
    "fn error(", "pub fn decode_event(", "pub fn encoded("))
request_type=item((ROOT/'served-core/src/session.rs').read_text(),'#[derive(Clone, Debug, PartialEq, Eq)]\npub enum ControlRequest')
# #225: the reader holds a mutating configuration request while an
# application grant drains; this harness's session has no grant (appnet
# None), so the actual classifier runs and the request passes at once.
configuration_holds=item((ROOT/'served-core/src/appnet_session.rs').read_text(),'pub fn configuration_holds(')
max_nets=re.search(r'^pub const MAX_NETS: usize = (\d+);$',(ROOT/'broker/src/lib.rs').read_text(),re.M).group(1)
assert 'pub const MAX: usize = absd_broker::MAX_NETS;' in (ROOT/'runtime/src/netchan.rs').read_text()

control='\n'.join(item(source, marker) for marker in (
    'struct Control {', 'enum Heard {', 'impl Control {', 'impl Drop for Control {'))
method=item(source,'    fn prompt_input(&mut self, mode: u8) {')
start=source.index('    fn discard_pending_input(&mut self) {')
end=start+source[start:].index('{')+1
depth=1
while depth:
    depth += (source[end]=='{') - (source[end]=='}')
    end+=1
discard=source[start:end]
start=source.index('    fn read_interactive(&mut self, input: &mut dyn io::BufRead, text: &mut String)')
end=start+source[start:].index('{')+1
depth=1
while depth:
    depth += (source[end]=='{') - (source[end]=='}')
    end+=1
read=source[start:end]
shell_source=(ROOT/'sh/src/lib.rs').read_text()
control = item(shell_source, '#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]\npub enum InterruptDisposition') + '\n' + control
plain_start=shell_source.index('pub fn read_interactive_plain(')
plain_end=shell_source.index('\n}\n',plain_start)+2
plain_read=shell_source[plain_start:plain_end]
plain_limit=next(line for line in shell_source.splitlines() if line.startswith('pub const MAX_SCRIPT_BYTES:'))
bin_dir=next(line for line in shell_source.splitlines() if line.startswith('pub const BIN_DIR:'))
start=source.index('    fn session_request(&mut self, request: SessionRequest)')
end=source.index('{',start)+1
depth=1
while depth:
    depth += (source[end]=='{') - (source[end]=='}')
    end+=1
request_method=source[start:end]
start=shell_source.index("pub enum SessionRequest<'a>")
request_enum=shell_source[start:shell_source.index('\n}',start)+2]

reader_module = r'''
mod receiver {
    use super::*;
    use std::{cell::RefCell,time::{Instant,Duration}};
    use control::Frame as ControlFrame;
    // As ssh/src/absd.rs names it. #263: read_request looks at the requests
    // pipe through this before it reads (crate::pipe_read::control_frame,
    // the production file, included below).
    use crate::absd_runtime::fsd as fsd_client;
    const CONTROL_LOOK:Duration=Duration::from_millis(10);
    const PIPE_WAIT_TICKS:u64=1;
    const ERROR_TIMEOUT:i64=-110;
    CONTROL_REQUEST
    SERVER_CONTROL
    impl Control { SERVER_CONSTRUCTOR }
    struct AbsdChild {control:Option<Control>,appnet:Option<crate::appnet_session::Lease>,held_configuration:Option<Vec<u8>>}
    impl AbsdChild { READ_REQUEST }
    thread_local! {
        static CHILD:RefCell<AbsdChild>=RefCell::new(fresh());
        static CLOCK:std::cell::Cell<u64>=const{std::cell::Cell::new(0)};
        static GOT:RefCell<Option<Vec<u8>>>=const{RefCell::new(None)};
        static HOLD:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
        static STATUS:std::cell::Cell<u8>=const{std::cell::Cell::new(0)};
    }
    fn fresh()->AbsdChild {AbsdChild{control:Some(Control::new((0,3))),appnet:None,held_configuration:None}}
    pub fn reset(){CHILD.with(|c|*c.borrow_mut()=fresh());CLOCK.with(|c|c.set(0));GOT.with(|g|*g.borrow_mut()=None);HOLD.with(|h|h.set(false));STATUS.with(|s|s.set(0));}
    pub fn withhold(value:bool){HOLD.with(|h|h.set(value));}
    pub fn status(value:u8){STATUS.with(|s|s.set(value));}
    pub fn clear_received(){GOT.with(|g|*g.borrow_mut()=None);} // observation only; FIFO/decoder remain intact
    pub fn got()->Option<Vec<u8>>{GOT.with(|g|g.borrow().clone())}
    pub fn pump(){
        let now=CLOCK.with(|c|{c.set(c.get()+11);Instant::now()+Duration::from_millis(c.get())});
        match CHILD.with(|c|c.borrow_mut().read_request(now)).unwrap(){
            Some(ControlRequest::Configuration(bytes))=>{GOT.with(|g|assert!(g.borrow_mut().replace(bytes).is_none()));if !HOLD.with(|h|h.get()){absd_runtime::input(control::reply(STATUS.with(|s|s.get()),"ok"));}}
            None=>{},other=>panic!("unexpected request {other:?}")
        }
    }
}
'''.replace('CONTROL_REQUEST',request_type).replace('SERVER_CONTROL',server_control).replace('SERVER_CONSTRUCTOR',server_constructor).replace('READ_REQUEST',reader)
harness=r'''
use std::{collections::BTreeMap, io};
struct Background;
mod tty { #[path="COMPLETION_PATH"] pub mod completion; }
SERVER_READER
#[path="CONTROL_PATH"] mod control;
#[path="PIPE_READ_PATH"] mod pipe_read;
#[path="KEY_WIRE_PATH"] mod key_wire;
#[path="CONFIG_REQUEST_PATH"] mod config_request;
mod appnet_session {
    CONFIGURATION_HOLDS
    // No application grant is live in this harness's session.
    pub struct Lease;
    impl Lease {
        pub fn configuration_may_proceed(&self, _: u64) -> bool { unreachable!("no application grant") }
        pub fn submit_release(&self, _: usize) -> bool { unreachable!("no application grant") }
    }
}
#[path="KEYBOARD_PATH"] mod sh_keyboard;
mod sh_foreground {
    use std::io;
    use super::key_wire::{self as wire, Decoder, Direction, Frame};
    FOREGROUND_CODECS
}
use control::{Decoder,Frame};
const KERNEL_TIMEOUT:i64=-110;
const ANSWER_TICKS:u64=10000;
SESSION_REQUEST
mod absd_runtime {
    pub mod session {pub fn channel()->Option<(u64,u64)> {Some((1,2))}}
    // #225: a shell started with no application network request channels.
    pub mod netchan {pub const MAX:usize=MAX_NETS;pub fn count()->usize{0}}
    pub fn boot_millis()->u64{0}
    use std::sync::{Mutex,atomic::{AtomicU64,Ordering}};
    static INPUT:Mutex<Vec<u8>>=Mutex::new(Vec::new());
    static WRITTEN:Mutex<Vec<u8>>=Mutex::new(Vec::new());
    static FIFO:Mutex<Vec<u8>>=Mutex::new(Vec::new());
    static BOUNDED:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
    static WRITES:AtomicU64=AtomicU64::new(0);
    static FULL:AtomicU64=AtomicU64::new(0);
    static BREAK_AT:AtomicU64=AtomicU64::new(u64::MAX);
    static BREAK_CODE:std::sync::atomic::AtomicI64=std::sync::atomic::AtomicI64::new(-32);
    static CLOSED:AtomicU64=AtomicU64::new(0);
    static CLOSE_CALLS:AtomicU64=AtomicU64::new(0);
    pub fn close(handle:u64)->Result<(),i64>{assert!(handle==1||handle==2);CLOSED.fetch_or(1<<handle,Ordering::Relaxed);CLOSE_CALLS.fetch_add(1,Ordering::Relaxed);Ok(())}
    pub fn closed()->(u64,u64){(CLOSED.load(Ordering::Relaxed),CLOSE_CALLS.load(Ordering::Relaxed))}
    pub fn resume_writes(){BREAK_AT.store(u64::MAX,Ordering::Relaxed);}
    pub fn bounded(){FIFO.lock().unwrap().clear();BOUNDED.store(true,Ordering::Relaxed);WRITES.store(0,Ordering::Relaxed);FULL.store(0,Ordering::Relaxed);BREAK_AT.store(u64::MAX,Ordering::Relaxed);CLOSED.store(0,Ordering::Relaxed);CLOSE_CALLS.store(0,Ordering::Relaxed);super::receiver::reset();}
    pub fn ordinary(){BOUNDED.store(false,Ordering::Relaxed);}
    pub fn full()->u64{FULL.load(Ordering::Relaxed)}
    pub fn fail_at(n:u64,code:i64){BREAK_AT.store(n,Ordering::Relaxed);BREAK_CODE.store(code,Ordering::Relaxed);}
    pub fn written()->Vec<u8>{WRITTEN.lock().unwrap().clone()}
    pub fn reset_written(){WRITTEN.lock().unwrap().clear();}
    static STDIN:Mutex<Vec<u8>>=Mutex::new(Vec::new());
    static READS:AtomicU64=AtomicU64::new(0);
    static TICK:AtomicU64=AtomicU64::new(0);
    pub fn input(bytes:Vec<u8>) {*INPUT.lock().unwrap()=bytes;}
    pub fn stdin(bytes:Vec<u8>) {*STDIN.lock().unwrap()=bytes;READS.store(0,Ordering::Relaxed);}
    pub fn reads()->u64 {READS.load(Ordering::Relaxed)}
    pub fn standard_stream_handles()->(u64,u64) {(100,101)}
    pub fn ticks()->u64 {TICK.fetch_add(1,Ordering::Relaxed)}
    pub fn read_within(handle:u64,out:&mut[u8],_:u64)->Result<usize,i64> {
        if handle==3 {
            let mut fifo=FIFO.lock().unwrap();let n=fifo.len().min(out.len());assert!(fifo.len()<=1024);
            if n==0{return Err(-110)}out[..n].copy_from_slice(&fifo[..n]);fifo.drain(..n);return Ok(n)
        }
        if handle==1 && BOUNDED.load(Ordering::Relaxed) && INPUT.lock().unwrap().is_empty(){super::receiver::pump();}
        if handle==100 {READS.fetch_add(1,Ordering::Relaxed);}
        let mut bytes=if handle==100 {STDIN.lock().unwrap()} else {INPUT.lock().unwrap()};
        if bytes.is_empty(){return Err(-110);}
        let n=bytes.len().min(out.len());out[..n].copy_from_slice(&bytes[..n]);bytes.drain(..n);Ok(n)
    }
    pub fn write_within(_:u64,bytes:&[u8],_:u64)->Result<usize,i64>{
        if !BOUNDED.load(Ordering::Relaxed){let n=bytes.len().min(256);WRITTEN.lock().unwrap().extend_from_slice(&bytes[..n]);return Ok(n)}
        let call=WRITES.fetch_add(1,Ordering::Relaxed);
        if call==BREAK_AT.load(Ordering::Relaxed){return Err(BREAK_CODE.load(Ordering::Relaxed))}
        if FIFO.lock().unwrap().len()==1024 {FULL.fetch_add(1,Ordering::Relaxed);super::receiver::pump();}
        let mut fifo=FIFO.lock().unwrap();let limit=match call{0=>1,1=>2,_=>256};
        let n=bytes.len().min(limit).min(1024-fifo.len());assert!(n>0);
        fifo.extend_from_slice(&bytes[..n]);assert!(fifo.len()<=1024);drop(fifo);
        WRITTEN.lock().unwrap().extend_from_slice(&bytes[..n]);
        if call<2 {super::receiver::pump();} // actual reader sees fragmented header
        Ok(n)
    }
    pub mod fsd {
        // The kernel's words: available, space, readers, writers. Handle 3
        // is sshd's end of the session's requests pipe, the bounded FIFO the
        // shell writes; its words are that FIFO's own, so sshd's look before
        // a read sees exactly what the read would find. Any other handle is
        // the shell's reply pipe, as before.
        pub fn pipe_info(handle:u64)->Result<[u64;4],i64> {
            let held=if handle==3 {super::FIFO.lock().unwrap().len()} else {super::INPUT.lock().unwrap().len()};
            let n=held as u64;
            Ok([n,1024-n,1,1])
        }
    }
}
CONTROL_SOURCE
mod shell {
    use std::io;
    BIN_DIR_CONST
    PLAIN_LIMIT
    PLAIN_READ
    pub fn read_interactive_record(_: &mut dyn std::io::BufRead, _: &mut String) -> std::io::Result<usize> {
        panic!("an unavailable local record producer must use ordinary lines")
    }
}
ABSD_STRUCT
impl Absd { ABSD_CONSTRUCTOR PROMPT_METHOD DISCARD_METHOD READ_METHOD REQUEST_METHOD }

fn fresh_shell()->Absd {Absd::new()}
fn payload()->Vec<u8>{let mut p=vec![5];p.extend_from_slice(&2u64.to_le_bytes());for c in [0u8,1]{p.push(c);p.extend_from_slice(&4096u16.to_le_bytes());p.extend(vec![b'x';4096]);}assert_eq!(p.len(),8207);p}
fn followup()->[u8;13]{[5,2,0,0,0,0,0,0,0,3,1,0,b'x']}
fn assert_retired(shell:&mut Absd,before:&[u8]) {
    assert!(shell.ended);assert!(shell.control.is_none());assert_eq!(absd_runtime::closed(),(6,2),"both existing channel ends must close exactly once");
    shell.prompt_input(1);assert!(shell.ended);assert!(shell.control.is_none());assert_eq!(absd_runtime::written(),before,"prompt revived retired conversation");
}
fn prefix_timeout() {
    let mut shell=fresh_shell();absd_runtime::bounded();absd_runtime::input(vec![]);absd_runtime::reset_written();absd_runtime::fail_at(34,-110);
    let first=shell.session_request(SessionRequest::Configuration(&payload()));assert_eq!(first.unwrap_err().kind(),io::ErrorKind::TimedOut);
    let before=absd_runtime::written();assert_eq!(before.len(),8195);assert!(receiver::got().is_none());absd_runtime::resume_writes();
    let second=shell.session_request(SessionRequest::Configuration(&followup()));
    println!("PREFIX TIMEOUT first_frame_bytes={} after_followup={} retired={} received={:?} second={:?}",before.len(),absd_runtime::written().len(),shell.ended,receiver::got().map(|b|b.len()),second);
    assert!(second.is_err(),"second request reused an ambiguous partial frame");assert_eq!(absd_runtime::written(),before);assert!(receiver::got().is_none());assert_retired(&mut shell,&before);
}
fn reply_timeout() {
    let mut shell=fresh_shell();absd_runtime::bounded();absd_runtime::input(vec![]);absd_runtime::reset_written();receiver::withhold(true);
    let first=shell.session_request(SessionRequest::Configuration(&payload()));assert_eq!(first.unwrap_err().kind(),io::ErrorKind::TimedOut);
    let before=absd_runtime::written();assert_eq!(before.len(),8210);assert_eq!(receiver::got(),Some(payload()));
    // Keep the original FIFO/decoder. This is a late first reply, not a new conversation.
    absd_runtime::input(control::reply(1,"late first response"));receiver::withhold(false);
    let second=shell.session_request(SessionRequest::Configuration(&followup()));
    println!("REPLY TIMEOUT after_followup={} retired={} second={:?}",absd_runtime::written().len(),shell.ended,second);
    assert!(second.is_err(),"late first reply was associated with a second request");assert_eq!(absd_runtime::written(),before);assert_retired(&mut shell,&before);
}
fn typed_refusal_and_local_encoding_refusal_stay_reusable() {
    let mut shell=fresh_shell();absd_runtime::bounded();absd_runtime::input(vec![]);absd_runtime::reset_written();
    // One byte past the CONFIG bound, which is five maximal components since
    // net-access joined the four (16405 before it).
    assert_eq!(control::MAX_APPLY_REQUEST,20504);
    assert_eq!(shell.session_request(SessionRequest::Configuration(&vec![1;control::MAX_APPLY_REQUEST+1])).unwrap_err().kind(),io::ErrorKind::InvalidInput);
    assert!(!shell.ended);assert!(shell.control.is_some());assert_eq!(absd_runtime::closed(),(0,0));assert!(absd_runtime::written().is_empty());
    receiver::status(1);
    assert_eq!(shell.session_request(SessionRequest::Configuration(&followup())).unwrap(),(1,"ok".into()));
    assert!(!shell.ended);assert!(shell.control.is_some());assert_eq!(absd_runtime::closed(),(0,0));
    receiver::clear_received();receiver::status(0); // only clear completed-output observation, never transport state
    assert_eq!(shell.session_request(SessionRequest::Configuration(&followup())).unwrap(),(0,"ok".into()));
    assert_eq!(absd_runtime::written().len(),32);assert!(!shell.ended);
}
fn main() {
    match std::env::args().nth(1).as_deref(){Some("prefix")=>{prefix_timeout();return},Some("late")=>{reply_timeout();return},_=>{}}
    typed_refusal_and_local_encoding_refusal_stay_reusable();
    let mut shell=fresh_shell();
    // The actual native request caller must reject before Control::ask can
    // write, and preserve every byte across 256-byte primitive short writes.
    for length in [4108usize,8207,12306,16405,20504] {
        absd_runtime::reset_written();absd_runtime::input(vec![]);absd_runtime::bounded();
        let payload=vec![0xa5;length];
        assert_eq!(shell.session_request(SessionRequest::Configuration(&payload)).unwrap(),(0,"ok".into()));
        let written=absd_runtime::written();assert_eq!(written.len(),length+3);
        let mut decoder=Decoder::new(control::REQUESTS);
        for chunk in written.chunks(256){decoder.push(chunk);}
        assert_eq!(decoder.next(),Ok(Some(Frame::Configuration(payload.clone()))));
        assert_eq!(receiver::got(),Some(payload));assert!(absd_runtime::full()>0,"1024-byte request FIFO never filled");
    }
    for (cut,code,kind) in [(1,-32,io::ErrorKind::BrokenPipe),(5,-110,io::ErrorKind::TimedOut)] {
        let mut failed=fresh_shell();absd_runtime::reset_written();absd_runtime::input(vec![]);absd_runtime::bounded();absd_runtime::fail_at(cut,code);
        let result=failed.session_request(SessionRequest::Configuration(&vec![1;8207]));
        assert_eq!(result.unwrap_err().kind(),kind);assert!(receiver::got().is_none(),"partial broken request reached owner dispatch");
        let before=absd_runtime::written();assert_retired(&mut failed,&before);
    }
    {
        let mut failed=fresh_shell();absd_runtime::bounded();absd_runtime::input(vec![]);absd_runtime::reset_written();absd_runtime::fail_at(0,-110);
        failed.prompt_input(1);let before=absd_runtime::written();assert_retired(&mut failed,&before);
    }
    absd_runtime::bounded();absd_runtime::reset_written();
    let error=shell.session_request(SessionRequest::Configuration(&vec![0xa5;control::MAX_APPLY_REQUEST+1])).unwrap_err();
    assert_eq!(error.kind(),io::ErrorKind::InvalidInput);
    assert!(absd_runtime::written().is_empty(),"oversize CONFIG published a request prefix");
    assert!(!shell.ended,"local refusal must leave the channel available");
    absd_runtime::ordinary();
    for mode in [1,2] {
        absd_runtime::input([control::interrupt(),control::reply(0,"")].concat());
        shell.prompt_input(mode);
        assert!(!shell.ended);
        assert!(std::mem::take(&mut shell.control.as_mut().unwrap().prompt_cancelled),"pre-ack cancellation was lost in prompt mode {mode}");
    }
    // An interrupt after the mode reply belongs to the new prompt and must
    // remain queued until the shell acknowledges the line it then reads.
    absd_runtime::input([control::reply(0,""),control::interrupt()].concat());
    shell.prompt_input(1);
    assert!(!shell.control.as_ref().unwrap().prompt_cancelled);
    absd_runtime::input(control::reply(0,""));
    shell.prompt_input(0);
    assert!(shell.control.as_ref().unwrap().prompt_cancelled,"post-ack prompt interrupt was lost");
    absd_runtime::input([control::interrupt(),control::reply(0,"")].concat());
    shell.prompt_input(0);
    assert!(shell.control.as_ref().unwrap().prompt_cancelled,"a real prompt cancellation was lost on mode0 ack");
    // A stale second cancellation does not imply another producer pause.
    // A normal mode-0 acknowledgement must not consume fresh input bytes.
    absd_runtime::input(control::reply(0,"paste-record-v2"));
    absd_runtime::stdin(b"fresh typing must remain intact\n".to_vec());
    shell.discard_pending_input();
    assert_eq!(absd_runtime::reads(),0,"unconfirmed pause drained fresh typing");
    absd_runtime::input(control::reply(control::INPUT_PAUSED,"paste-record-v2"));
    absd_runtime::stdin(b"cancelled pending bytes\n".to_vec());
    shell.discard_pending_input();
    assert!(absd_runtime::reads()>0,"confirmed pause did not drain cancelled input");
    assert!(!shell.ended);
    absd_runtime::input(control::reply(control::INPUT_PAUSED,"paste-record-v2"));
    absd_runtime::stdin(vec![b'x';1024*1024]);
    shell.discard_pending_input();
    assert_eq!(absd_runtime::reads(),4097,"exact bound needs an empty final probe");
    assert!(!shell.ended,"exact-bound drain must not end the session");
    absd_runtime::input(control::reply(0,"unsupported"));
    shell.prompt_input(1);
    assert!(!shell.ended && !shell.paste_records && !shell.pause_confirmed);
    let mut lines=std::io::Cursor::new(b"first\nsecond\n");
    let mut text=String::new();
    assert_eq!(shell.read_interactive(&mut lines,&mut text).unwrap(),6);
    assert_eq!(text,"first\n");
    text.clear();
    assert_eq!(shell.read_interactive(&mut lines,&mut text).unwrap(),7);
    assert_eq!(text,"second\n");
    absd_runtime::input(control::reply(0,"unsupported"));
    absd_runtime::stdin(b"already delivered local input\n".to_vec());
    shell.discard_pending_input();
    assert!(!shell.ended && !shell.pause_confirmed);
    assert_eq!(absd_runtime::reads(),0,"unsupported local pause must not drain inherited input");
    absd_runtime::input(control::reply(1,"refused"));
    shell.prompt_input(1);
    assert!(shell.ended);
    assert!(shell.control.as_ref().unwrap().prompt_cancelled,"failed ack cleared cancellation");
}
'''.replace('COMPLETION_PATH',str(ROOT/'ssh/terminal/src/completion.rs')).replace('CONTROL_PATH',str(ROOT/'served-core/src/control.rs')).replace('PIPE_READ_PATH',str(ROOT/'served-core/src/pipe_read.rs')).replace('KEY_WIRE_PATH',str(ROOT/'runtime/src/keyboard_wire.rs')).replace('KEYBOARD_PATH',str(ROOT/'src/sh_keyboard.rs')).replace('FOREGROUND_CODECS',foreground_codecs).replace('ABSD_STRUCT',absd_struct).replace('ABSD_CONSTRUCTOR',absd_constructor).replace('CONTROL_SOURCE',control).replace('PROMPT_METHOD',method).replace('DISCARD_METHOD',discard).replace('READ_METHOD',read).replace('PLAIN_LIMIT',plain_limit).replace('BIN_DIR_CONST',bin_dir).replace('PLAIN_READ',plain_read).replace('REQUEST_METHOD',request_method).replace('SESSION_REQUEST',request_enum).replace('SERVER_READER',reader_module).replace('CONFIG_REQUEST_PATH',str(ROOT/'served-core/src/config_request.rs')).replace('CONFIGURATION_HOLDS',configuration_holds).replace('MAX_NETS',max_nets)
with tempfile.TemporaryDirectory(prefix='absd-prompt-ack-') as temp:
    src=Path(temp)/'test.rs'; binary=Path(temp)/'test';src.write_text(harness)
    subprocess.run(['rustc','--edition=2024','-Adead_code',str(src),'-o',str(binary)],check=True)
    for case in (sys.argv[1:] or ['prefix','late','ordinary']):
        subprocess.run([str(binary),case],check=True)
print('PROMPT MODE ACK: primary/continuation/mode0/failure retain cancellation; native CONFIG limits/FIFO, ambiguous IO retirement, late replies and reusable typed/local refusals')
