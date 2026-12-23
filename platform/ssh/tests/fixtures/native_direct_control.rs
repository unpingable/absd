//! Exact native backend consumers are inserted by test-native-direct-control.py.
//! The Connection and Sunset client/server are canonical code, not substitutes.
#![allow(dead_code)]
use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use crate::control::{self, Decoder, Frame as ControlFrame};
use crate::keyboard_wire as wire;
use absd_served_core::presentation::COMPONENT;

const PIPE_WAIT_TICKS: u64 = 1;
const ERROR_TIMEOUT: i64 = -110;
const CONTROL_LOOK: Duration = Duration::from_millis(10);
const MOTD: &[u8] = b"Welcome to ABSD over SSH.\n";
#[derive(Clone, Copy, Debug)]
enum Outcome { Code(i32), Pending, Error }
#[derive(Default)]
struct State {
    now: Option<Instant>, ticks: u64,
    output: VecDeque<u8>, requests: VecDeque<u8>, events: Vec<u8>,
    exited: bool, close_after_wait: bool, outcome: Option<Outcome>,
    waits: usize, kills: usize, reaps: usize, closes: Vec<u64>,
    request_reads: usize, request_infos: usize, events_infos: usize,
    // The child closed its foreground endpoint but may still run and write.
    endpoint_closed: bool, close_endpoint_on_output: bool,
    // The child exits once its stdout has been read; the clock advances per
    // look so the live-child status cadence can come due.
    exit_when_drained: bool, advance: bool,
    // Bytes the client sends on the session's stdin; what reached the child;
    // the child exits once that many stdin bytes have arrived.
    client_input: Vec<u8>, child_stdin: Vec<u8>, exit_after_stdin: Option<usize>,
}
thread_local! {static STATE: RefCell<State> = RefCell::new(State::default());}
fn clock_now() -> Instant {
    STATE.with(|s| {let mut s=s.borrow_mut(); let now=s.now.unwrap(); if s.advance {s.now=Some(now+Duration::from_millis(1));} now})
}
fn with_state<T>(f: impl FnOnce(&mut State) -> T) -> T {STATE.with(|s| f(&mut s.borrow_mut()))}
// Native session_exit reads fault facts through std::os::absd; host statuses
// carry none, so it maps a status exactly as exit_of does without a fault.
fn session_exit(status: ExitStatus) -> Exit { exit_of(status.code(), None) }
mod absd_runtime {
    pub fn ticks() -> u64 { super::with_state(|s| s.ticks) }
    // runtime/src/lib.rs boot_millis over the fixture's ticks.
    pub fn boot_millis() -> u64 { (u128::from(ticks()) * 1193 * 3000 / 3_579_545) as u64 }
    pub fn close(h:u64) -> Result<(),i64> {super::with_state(|s|s.closes.push(h));Ok(())}
    pub fn write_within(h:u64,b:&[u8],_:u64)->Result<usize,i64> {
        if h==5 {return super::with_state(|s| {if s.exited {return Err(-32)} let n=b.len().min(256); s.child_stdin.extend_from_slice(&b[..n]); Ok(n)});}
        super::with_state(|s| {assert_eq!(h,1); if s.exited || s.endpoint_closed {return Err(-32)} s.events.extend_from_slice(b);Ok(b.len().min(256))})
    }
    pub fn read_within(h:u64,b:&mut[u8],_:u64)->Result<usize,i64> {
        super::with_state(|s| {
            if h==3 && s.close_endpoint_on_output {s.endpoint_closed=true;}
            let q=match h {2=>{s.request_reads+=1;&mut s.requests},3=>&mut s.output,4=>return Ok(0),_=>panic!("unknown pipe")};
            let n=q.len().min(b.len()).min(256);
            for out in &mut b[..n] {*out=q.pop_front().unwrap();}
            if n>0 || s.exited {Ok(n)} else {Err(-110)}
        })
    }
}
mod fsd_client {
    pub fn private_channel_active()->bool{false}
    pub fn pipe_info(h:u64)->Result<[u64;4],i64> {
        super::with_state(|s| Ok(match h {
            1=>{s.events_infos+=1;[s.events.len() as u64,8192-s.events.len() as u64,u64::from(!(s.exited||s.endpoint_closed)),1]},
            2=>{s.request_infos+=1;[s.requests.len() as u64,8192-s.requests.len() as u64,1,u64::from(!(s.exited||s.endpoint_closed))]},
            3=>[s.output.len() as u64,8192-s.output.len() as u64,1,u64::from(!s.exited)],
            4=>[0,8192,1,0],
            5=>[0,8192,1,1],
            _=>panic!("unknown pipe")
        }))
    }
}
trait AsRawHandle {fn as_raw_handle(&self)->u64;}
struct PrimitivePipe(u64);
impl AsRawHandle for PrimitivePipe {fn as_raw_handle(&self)->u64{self.0}}
type ChildStdin=PrimitivePipe;
type ChildStdout=PrimitivePipe;
type ChildStderr=PrimitivePipe;
struct Child;
impl Child {
    fn try_reap(&mut self)->io::Result<Option<ExitStatus>>{self.try_wait()}
    fn try_wait(&mut self)->io::Result<Option<ExitStatus>> {
        with_state(|s| {
            s.waits+=1;
            if s.exit_when_drained && s.output.is_empty() {s.exited=true;}
            if s.exit_after_stdin.is_some_and(|n| s.child_stdin.len()>=n) {s.exited=true;}
            if s.close_after_wait {
                s.close_after_wait=false;s.exited=true;
                return Ok(None); // Exit races the completed Pending observation.
            }
            match s.outcome.unwrap() {
                Outcome::Code(c) if s.exited=>Ok(Some(ExitStatus::from_raw(c<<8))),
                Outcome::Error=>Err(io::Error::other("wait primitive failed")),
                _=>Ok(None),
            }
        })
    }
    // A killed page writer writes no more of its page.
    fn kill(&mut self)->io::Result<()> {with_state(|s|{s.kills+=1;s.exited=true;if s.exit_when_drained {s.output.clear();}});Ok(())}
    fn wait(&mut self)->io::Result<ExitStatus> {with_state(|s|{s.reaps+=1;});Ok(ExitStatus::from_raw(9))}
}
struct Ticket;
impl Ticket {fn exit(&self)->Option<Exit>{panic!("no document child") } fn cancel(&self){panic!("no document child")}}
struct Binding;
enum EndingChild{Process(Child)}
struct Ending {child:EndingChild,control:Option<Control>,accounted:bool,intent:bool,last_error:Option<String>,document:Option<()>,stdout:Option<ChildStdout>,stderr:Option<ChildStderr>,pid:u32,since:Instant,sent:bool,read:Option<Instant>,_binding:Option<Binding>}
impl Ending {fn step(&mut self,_:Instant)->bool{panic!("no shell END in native direct fixture")}}
thread_local! {static ENDING: RefCell<Vec<Ending>> = const {RefCell::new(Vec::new())};}
struct AbsdChild {
    child:Option<Child>, document:Option<Ticket>,stdin:Option<ChildStdin>,stdout:Option<ChildStdout>,stderr:Option<ChildStderr>,
    ended:bool,next_wait:Option<Instant>,control:Option<Control>,control_lost:bool,
    foreground:Option<DirectControl>,provenance:wire::Provenance,pid:u32,binding:Option<Binding>,
    // #227: whether a bridge call moved child output.
    output_moved:bool,
    // #225: these sessions hold no application network grant.
    appnet:Option<crate::appnet_session::Lease<NoNetChannel,(),()>>,held_configuration:Option<Vec<u8>>,
}
struct NoNetChannel;
impl crate::appnet_session::Channel for NoNetChannel {
    fn requests(&self)->Result<(u64,u64),i64>{unreachable!("no application network channel")}
    fn read(&mut self,_:&mut [u8])->Result<usize,i64>{unreachable!("no application network channel")}
    fn write(&mut self,_:&[u8])->Result<usize,i64>{unreachable!("no application network channel")}
}
// EXTRACT_DIRECT
// EXTRACT_CONTROL
// EXTRACT_READ_PIPE
impl SessionChild for AbsdChild {
// EXTRACT_TRAIT
}
impl AbsdChild {
// EXTRACT_INHERENT
}
struct Spawn {hello_queued:bool}
impl Spawner for Spawn {
    type Child=AbsdChild;
    fn machine_request(&mut self,_:MachineRequest)->Result<String,String>{panic!("no machine request")}
    fn spawn(&mut self,_:&Command,terminal:Option<&Terminal>)->io::Result<AbsdChild>{
        let provenance=wire::Provenance{stdin:if terminal.is_some(){wire::InputKind::Terminal}else{wire::InputKind::Stream},stdout_terminal:terminal.is_some(),stderr_terminal:terminal.is_some()};
        let mut foreground=DirectControl::new((1,2),provenance);
        if !self.hello_queued {assert!(foreground.flush()?);assert!(!with_state(|s|s.events.is_empty()));}
        Ok(AbsdChild{child:Some(Child),document:None,stdin:Some(PrimitivePipe(5)),stdout:Some(PrimitivePipe(3)),stderr:Some(PrimitivePipe(4)),ended:false,next_wait:None,control:None,control_lost:false,foreground:Some(foreground),provenance,pid:2,binding:None,output_moved:false,appnet:None,held_configuration:None})
    }
}

// Actual OpenSSH client, with canonical Connection handling loopback bytes.
struct ClientGuard(Option<std::process::Child>);
impl Drop for ClientGuard {
    fn drop(&mut self){if let Some(child)=self.0.as_mut(){let _=child.kill();let _=child.wait();}}
}
fn identity_directory()->std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir=std::path::PathBuf::from(std::env::var_os("ABSD_NATIVE_TEST_IDENTITY_DIR").expect("fixture identity root"));
    std::fs::create_dir_all(&dir).unwrap();std::fs::set_permissions(&dir,std::fs::Permissions::from_mode(0o700)).unwrap();
    if !dir.join("client").exists(){
        let status=std::process::Command::new("/usr/bin/ssh-keygen").args(["-q","-t","ed25519","-N","","-C","served-deadline01-loopback-only","-f"]).arg(dir.join("client")).status().unwrap();
        assert!(status.success());
    }
    dir
}
fn conversation(queued:bool, age:u64, pty:bool)->(Vec<u8>,Option<u32>,bool) {
    conversation_with(Spawn{hello_queued:queued},age,pty,usize::MAX)
}
fn conversation_with<S:Spawner>(mut spawn:S, age:u64, pty:bool, transport_chunk:usize)->(Vec<u8>,Option<u32>,bool) {
    use std::io::{Read,Write};
    use std::net::{TcpListener,Shutdown};
    use std::process::Stdio;
    let dir=identity_directory();
    let listener=TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port=listener.local_addr().unwrap().port();
    let host_signing=sunset::ed25519_dalek::SigningKey::from_bytes(&[7;32]);
    let host_public=host_signing.verifying_key().to_bytes();
    use base64::Engine;
    std::fs::write(dir.join("known_hosts"),format!("[127.0.0.1]:{port} ssh-ed25519 {}\n",base64::engine::general_purpose::STANDARD.encode(crate::keys::public_blob(&host_public)))).unwrap();
    let authorized=crate::keys::load_authorized(&dir.join("client.pub")).unwrap();
    let host=SignKey::Ed25519(host_signing);
    let identity=Identity{host_key:&host,authorized:&authorized};
    let mut ssh=ClientGuard(Some(std::process::Command::new("/usr/bin/ssh")
        .args(["-F","/dev/null","-p",&port.to_string(),"-i"]).arg(dir.join("client"))
        .args(["-o","IdentitiesOnly=yes","-o","IdentityAgent=none","-o","ForwardAgent=no","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","GlobalKnownHostsFile=/dev/null","-o","ConnectTimeout=5","-o","LogLevel=ERROR","-o"])
        .arg(format!("UserKnownHostsFile={}",dir.join("known_hosts").display()))
        .arg(if pty{"-tt"}else{"-T"}).args(["operator@127.0.0.1","/bin/cat /etc/motd"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()));
    let mut _input=ssh.0.as_mut().unwrap().stdin.take();
    let client_input=with_state(|s| std::mem::take(&mut s.client_input));
    let _writer=(!client_input.is_empty()).then(|| {
        let mut pipe=_input.take().unwrap();
        std::thread::spawn(move || {use std::io::Write; let _=pipe.write_all(&client_input);})
    });
    // Drain the real client's output while it runs, including fixtures larger
    // than the host stdout pipe. Bound capture independently of the product.
    let stdout=ssh.0.as_mut().unwrap().stdout.take().unwrap();
    let reader=std::thread::spawn(move || {
        let mut out=Vec::new();
        stdout.take(2*1024*1024+1).read_to_end(&mut out).unwrap();
        assert!(out.len()<=2*1024*1024,"loopback capture exceeded2MiB");
        out
    });
    let until=Instant::now()+Duration::from_secs(15);
    let (mut stream,peer)=loop{
        match listener.accept(){Ok(pair)=>break pair,Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{},Err(e)=>panic!("loopback accept {e}")}
        assert!(Instant::now()<until,"OpenSSH did not connect");std::thread::sleep(Duration::from_millis(1));
    };
    assert!(peer.ip().is_loopback());stream.set_nonblocking(true).unwrap();
    let now=clock_now();
    let mut server=Connection::new(71,now-Duration::from_millis(age));
    let limits=Limits{auth_timeout:Duration::from_secs(1_000_000),idle_timeout:Duration::from_secs(1_000_000),max_auth_failures:6};
    let mut write_closed=false;let mut input_closed=false;
    loop{
        let mut bytes=[0;4096];
        match stream.read(&mut bytes){
            Ok(0) if !input_closed=>{server.input_closed(InputClose::Eof);input_closed=true;},
            Ok(n) if n>0=>server.push_input(&bytes[..n],now),
            Ok(_)=>{},Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{},Err(e)=>panic!("loopback recv {e}"),
        }
        server.pump(&mut spawn,&identity,&limits,now);
        if server.output_pending(){
            let output=server.output();
            match stream.write(&output[..output.len().min(transport_chunk)]){
                Ok(n) if n>0=>server.consume_output(n,now),Ok(_)=>{},
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{},Err(e)=>panic!("loopback send {e}"),
            }
        }
        if server.ended().is_some() && !server.output_pending() && !write_closed {
            stream.shutdown(Shutdown::Write).unwrap();write_closed=true;
        }
        if ssh.0.as_mut().unwrap().try_wait().unwrap().is_some(){
            let output=ssh.0.take().unwrap().wait_with_output().unwrap();
            assert!(output.stderr.is_empty(),"OpenSSH stderr {:?}",String::from_utf8_lossy(&output.stderr));
            return(reader.join().unwrap(),output.status.code().map(|c|c as u32),server.session.sent_close);
        }
        assert!(Instant::now()<until,"bounded loopback conversation stalled: {:?}",server.ended());
        std::thread::sleep(Duration::from_millis(1));
    }
}

// This producer fixes the ordering schedule: its earlier output becomes
// readable after the bridge's empty read but before the prompt request is
// returned. Only the producer is synthetic; SSH framing and delivery use
// the canonical Connection and real OpenSSH client above.
struct PromptChild {
    output: VecDeque<u8>,
    requested: bool,
    done: bool,
    mode: u8,
    output_bytes: usize,
    exit_after_request: bool,
}
impl SessionChild for PromptChild {
    fn read_stdout(&mut self, bytes: &mut [u8]) -> io::Result<Option<usize>> {
        if self.output.is_empty() {
            return Ok(self.done.then_some(0));
        }
        let count = bytes.len().min(self.output.len());
        for byte in &mut bytes[..count] {
            *byte = self.output.pop_front().unwrap();
        }
        Ok(Some(count))
    }
    fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(Some(0))
    }
    fn write_stdin(&mut self, bytes: &[u8]) -> io::Result<Option<usize>> {
        Ok(Some(bytes.len()))
    }
    fn close_stdin(&mut self) {}
    fn try_wait(&mut self) -> io::Result<Option<Exit>> {
        if self.exit_after_request && self.requested {
            self.done = true;
        }
        Ok(self.done.then_some(Exit::Code(if self.exit_after_request { 7 } else { 0 })))
    }
    fn terminate(&mut self) {
        self.done = true;
    }
    fn control_request(&mut self, _: Instant) -> Result<Option<ControlRequest>, String> {
        if self.requested {
            return Ok(None);
        }
        self.requested = true;
        if self.output_bytes == 0 {
            self.output.extend(b"LINE:0\n");
        } else {
            self.output.extend(std::iter::repeat_n(b'x', self.output_bytes));
        }
        Ok(Some(ControlRequest::InputMode(self.mode, Vec::new())))
    }
    fn control_reply(&mut self, status: u8, _: &str) {
        assert_eq!(status, 0);
        self.output.extend(b"absd$ ");
        self.done = true;
    }
}
struct PromptSpawn(u8, usize, bool);
impl Spawner for PromptSpawn {
    type Child = PromptChild;
    fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> {
        panic!()
    }
    fn spawn(&mut self, _: &Command, terminal: Option<&Terminal>) -> io::Result<PromptChild> {
        assert!(terminal.is_some());
        Ok(PromptChild {
            output: VecDeque::new(),
            requested: false,
            done: false,
            mode: self.0,
            output_bytes: self.1,
            exit_after_request: self.2,
        })
    }
}
#[test]
fn prompt_enable_follows_pending_output_on_real_ssh_transport() {
    for mode in [1, 2] {
        for chunk in [usize::MAX, 7] {
            reset(0, Outcome::Pending);
            let (output, status, closed) = conversation_with(PromptSpawn(mode, 0, false), 0, true, chunk);
            assert_eq!(
                output, b"LINE:0\r\n\x1b[?2004habsd$ ",
                "prompt mode={mode}, transport chunk={chunk}"
            );
            assert_eq!(status, Some(0));
            assert!(closed);
        }
    }
}

#[test]
fn prompt_drain_budget_includes_normal_bridge_reads() {
    for mode in [1, 2] {
        reset(0, Outcome::Pending);
        // A producer already beyond the documented budget when its request
        // arrives. All canonical bridge/control reads must share that budget.
        let (output, status, closed) = conversation_with(
            PromptSpawn(mode, 1_052_672, false), 0, true, usize::MAX,
        );
        let enable = output.windows(8).position(|bytes| bytes == b"\x1b[?2004h").unwrap();
        assert_eq!(enable, 1_048_576, "normal bridge bypassed the prompt drain budget");
        assert!(output[..enable].iter().all(|b| *b == b'x'));
        assert_eq!(&output[enable + 8..], [vec![b'x'; 4096], b"absd$ ".to_vec()].concat());
        assert_eq!(status, Some(0));
        assert!(closed);
    }
}

#[test]
fn shell_exit_during_prompt_drain_delivers_remaining_output_and_closes() {
    for mode in [1, 2] {
        reset(0, Outcome::Pending);
        let (output, status, closed) = conversation_with(
            PromptSpawn(mode, 8192, true), 0, true, usize::MAX,
        );
        assert_eq!(output, vec![b'x'; 8192]);
        assert_eq!(status, Some(7));
        assert!(closed);
    }
}

fn reset(age:u64,outcome:Outcome){with_state(|s|*s=State{now:Some(Instant::now()+Duration::from_millis(age)),ticks:age,output:MOTD.iter().copied().collect(),outcome:Some(outcome),close_after_wait:true,..State::default()});}
fn natural(queued:bool){
    for age in [0,100_000] {for code in [0,7] {for pty in [false,true] {
        reset(age,Outcome::Code(code));
        let (output,status,closed)=conversation(queued,age,pty);
        with_state(|s|println!("native observation queued={queued} age={age} pty={pty} status={status:?} output={output:?} remaining={} waits={} kills={} event_infos={} request_infos={}",s.output.len(),s.waits,s.kills,s.events_infos,s.request_infos));
        let expected=if pty {b"Welcome to ABSD over SSH.\r\n".as_slice()}else{MOTD};
        assert_eq!(output,expected,"stdout remains exact");
        assert_eq!(status,Some(code as u32),"natural status must survive native endpoint EOF (queued={queued}, age={age}, pty={pty})");
        assert!(closed);
        with_state(|s|{assert!(s.waits>=2,"final observation bypasses live-child cadence");assert_eq!(s.kills,0);assert_eq!(s.reaps,0);});
    }}}
}
#[test] fn native_queued_hello_eof_keeps_natural_status(){natural(true);}
#[test] fn native_flushed_hello_request_eof_keeps_natural_status(){natural(false);}
// A child whose status cannot be observed still ends the session, abnormally.
// (A live child that closed its endpoint is no longer killed: see
// native_released_endpoint_keeps_output_and_exit_status.)
#[test] fn native_unknown_child_still_ends_abnormally(){
    for queued in [false,true] {for outcome in [Outcome::Error] {
        reset(0,outcome);
        let (output,status,closed)=conversation(queued,0,false);
        assert_eq!(output,MOTD);assert_eq!(status,Some(255));assert!(closed);
        with_state(|s|assert_eq!(s.kills,1));
    }}
}
#[test] fn native_already_exited_control(){
    reset(0,Outcome::Code(0));with_state(|s|{s.close_after_wait=false;s.exited=true;});
    let (out,status,closed)=conversation(true,0,false);
    assert_eq!(out,MOTD);assert_eq!(status,Some(0));assert!(closed);
}
fn push(frame:wire::Frame){let mut bytes=[0;wire::MAX_FRAME];let n=frame.encode(&mut bytes).unwrap();with_state(|s|s.requests.extend(&bytes[..n]));}
fn controlled_child()->(Connection<AbsdChild>,Spawn){
    reset(100_000,Outcome::Pending);with_state(|s|{s.close_after_wait=false;s.output.clear();});
    let now=clock_now();let mut spawn=Spawn{hello_queued:false};
    let terminal=Terminal::local_fixed();
    let child=spawn.spawn(&Command::Exec("probe".into()),Some(&terminal)).unwrap();
    let mut conn=Connection::new(99,now-Duration::from_millis(100_000));
    conn.session.child=Some(child);conn.session.tty=Some(LineDiscipline::new());
    (conn,spawn)
}
#[test] fn native_live_malformed_and_partial_requests_remain_fail_closed(){
    for partial in [false,true] {
        let(mut conn,mut spawn)=controlled_child();
        if partial {
            with_state(|s|s.requests.push_back(1));
            conn.control(&mut spawn,clock_now());
            assert!(conn.session.exit.is_none());
            with_state(|s|s.exited=true);
        }else{with_state(|s|s.requests.push_back(255));}
        conn.control(&mut spawn,clock_now());
        assert_eq!(conn.session.exit,Some(Exit::Abnormal));
        assert_eq!(conn.session.foreground.producer.phase(),crate::keyboard::Phase::Ended);
        with_state(|s|assert_eq!(s.kills,1));
    }
}
// The same with the hello (or a reply) still queued: the failed events write
// must not turn unread request bytes into a clean release.
#[test] fn native_queued_reply_with_torn_or_malformed_request_still_fails_closed(){
    for byte in [1u8,255] {
        reset(100_000,Outcome::Pending);with_state(|s|{s.close_after_wait=false;s.output.clear();});
        let now=clock_now();let mut spawn=Spawn{hello_queued:true};
        let terminal=Terminal::local_fixed();
        let child=spawn.spawn(&Command::Exec("probe".into()),Some(&terminal)).unwrap();
        let mut conn=Connection::new(99,now-Duration::from_millis(100_000));
        conn.session.child=Some(child);conn.session.tty=Some(LineDiscipline::new());
        with_state(|s|{s.requests.push_back(byte);s.endpoint_closed=true;});
        for _ in 0..4 {conn.control(&mut spawn,clock_now());}
        assert_eq!(conn.session.exit,Some(Exit::Abnormal),"request byte {byte} with a queued hello");
        with_state(|s|assert_eq!(s.kills,1,"request byte {byte} with a queued hello"));
    }
}
#[test] fn native_active_keys_eof_retires_even_when_natural_status_is_preserved(){
    let(mut conn,mut spawn)=controlled_child();
    push(wire::Frame::new(wire::Kind::Declare,1,0,1,&[wire::DataIntent::Unused as u8]).unwrap());
    push(wire::Frame::new(wire::Kind::Acquire,1,0,2,&[wire::DataIntent::Unused as u8]).unwrap());
    for _ in 0..8 {conn.control(&mut spawn,clock_now());}
    assert!(conn.session.foreground.producer.keys_enabled());
    assert_eq!(conn.session.child.as_mut().unwrap().try_wait().unwrap(),None);
    with_state(|s|{s.outcome=Some(Outcome::Code(7));s.exited=true;});
    conn.control(&mut spawn,clock_now());
    assert_eq!(conn.session.exit,Some(Exit::Code(7)));
    assert_eq!(conn.session.foreground.producer.phase(),crate::keyboard::Phase::Ended);
    assert!(!conn.session.foreground.producer.keys_enabled());
    with_state(|s|assert_eq!(s.kills,0));
}

// A program that connects to its foreground endpoint and drops it (man or
// more without a terminal) keeps running: all of its output and its own exit
// status reach the client, and nothing is killed.
fn page()->Vec<u8>{
    let mut page=Vec::new();let mut n=0;
    while page.len()<25843 {page.extend(format!("line {n:05} of a page that outlives its keyboard endpoint\n").bytes());n+=1;}
    page.truncate(25843);page
}
#[test] fn native_released_endpoint_keeps_output_and_exit_status(){
    let page=page();
    for queued in [false,true] {for code in [0,7] {for pty in [false,true] {
        reset(0,Outcome::Code(code));
        with_state(|s|{s.close_after_wait=false;s.output=page.iter().copied().collect();s.close_endpoint_on_output=true;s.exit_when_drained=true;s.advance=true;});
        let (output,status,closed)=conversation(queued,0,pty);
        let expected=if pty {page.split(|b|*b==b'\n').collect::<Vec<_>>().join(b"\r\n".as_slice())}else{page.clone()};
        assert_eq!(output.len(),expected.len(),"every byte after the release arrives (queued={queued}, pty={pty})");
        assert_eq!(output,expected);
        assert_eq!(status,Some(code as u32),"the child's own status, not 255 (queued={queued}, code={code}, pty={pty})");
        assert!(closed);
        with_state(|s|{assert_eq!(s.kills,0);assert_eq!(s.reaps,0);assert!(s.output.is_empty());});
    }}}
}
// Releasing the endpoint while holding raw keys retires the lease through the
// ordinary restoration path; the child keeps running until it exits.
#[test] fn native_release_during_active_lease_restores_and_keeps_child(){
    let(mut conn,mut spawn)=controlled_child();
    push(wire::Frame::new(wire::Kind::Declare,1,0,1,&[wire::DataIntent::Unused as u8]).unwrap());
    push(wire::Frame::new(wire::Kind::Acquire,1,0,2,&[wire::DataIntent::Unused as u8]).unwrap());
    for _ in 0..8 {conn.control(&mut spawn,clock_now());}
    assert!(conn.session.foreground.producer.keys_enabled());
    with_state(|s|s.endpoint_closed=true);
    for _ in 0..4 {conn.control(&mut spawn,clock_now());}
    assert_eq!(conn.session.exit,None,"a live child is not ended by its endpoint closing");
    assert!(conn.session.foreground.cooked(),"cooked delivery (and the child's stdin) resumes");
    assert!(!conn.session.foreground.producer.keys_enabled());
    assert!(conn.session.child.as_ref().unwrap().foreground.is_none());
    with_state(|s|assert_eq!(s.kills,0));
    with_state(|s|{s.outcome=Some(Outcome::Code(3));s.exited=true;});
    assert_eq!(conn.session.child.as_mut().unwrap().final_wait().unwrap(),Some(Exit::Code(3)));
    with_state(|s|assert_eq!(s.kills,0));
}

// `more` reading its stdin without a terminal: after it releases the endpoint,
// the client's stdin keeps reaching it (delivery is gated on cooked mode),
// so it gets every byte and its own exit status.
#[test] fn native_released_endpoint_keeps_stdin_flowing(){
    let page=page();
    for queued in [false,true] {
        reset(0,Outcome::Code(0));
        with_state(|s|{s.close_after_wait=false;s.close_endpoint_on_output=true;s.advance=true;s.client_input=page.clone();s.exit_after_stdin=Some(page.len());});
        let (output,status,closed)=conversation(queued,0,false);
        assert_eq!(output,MOTD);
        with_state(|s|{assert_eq!(s.child_stdin.len(),page.len(),"every stdin byte after the release reaches the child (queued={queued})");assert_eq!(s.child_stdin,page);assert_eq!(s.kills,0);});
        assert_eq!(status,Some(0));assert!(closed);
    }
}
// #263: a shell's session control channel as `read_request` looks at it. The
// fixture's bounded read of an empty requests pipe is the timed read, which
// on ABSD holds every session's pass for its tick or two.
#[test] fn native_idle_shell_control_is_looked_at_and_not_read(){
    let(mut conn,_spawn)=controlled_child();
    let child=conn.session.child.as_mut().unwrap();
    child.foreground=None;child.control=Some(Control::new((1,2)));
    with_state(|s|{s.request_reads=0;s.request_infos=0;});
    let start=clock_now();
    for look in 0..5 {
        assert_eq!(child.control_request(start+CONTROL_LOOK*look),Ok(None));
        assert_eq!(child.control_request(start+CONTROL_LOOK*look+Duration::from_millis(5)),Ok(None));
    }
    with_state(|s|assert_eq!((s.request_reads,s.request_infos),(0,5),"one look per interval; an empty pipe is not read"));
    // A request is read at the next look, and the shell's exit still ends the channel.
    with_state(|s|s.requests.extend(control::encode(control::LIST,&[]).unwrap()));
    assert_eq!(child.control_request(start+CONTROL_LOOK*5),Ok(Some(ControlRequest::List)));
    with_state(|s|assert_eq!(s.request_reads,1));
    with_state(|s|s.exited=true);
    assert_eq!(child.control_request(start+CONTROL_LOOK*6),Err("the shell closed it".to_string()));
    assert!(child.control.is_none());
}
