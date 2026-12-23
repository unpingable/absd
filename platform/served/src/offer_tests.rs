// Compile the actual offer state machine against short, nonblocking pipes.
use std::cell::RefCell;
#[path = "offers.rs"]
mod offers;
mod offer_image {
    pub fn current(_: &str, _: [u8; 32]) -> bool {
        true
    }
    pub fn path(program: &str) -> String {
        format!("/var/state/facts/service-{program}")
    }
    pub fn install(_: &str, _: [u8; 32]) -> Result<(), String> {
        Ok(())
    }
}
mod absd_net {
    pub enum NetError {
        Finished,
        Failed,
    }
}
use absd_net::NetError;
mod fsd_client {
    pub fn private_channel_active() -> bool {
        true
    }
}
mod task {
    pub struct Supervisor;
    impl Supervisor {
        pub fn retiring() -> bool {
            true
        }
    }
}
struct Mount(Vec<u8>, bool);
impl Mount {
    fn new(p: &[u8], write: bool) -> Self {
        Self(p.to_vec(), write)
    }
}
enum Exit {
    Code(i32),
}
struct AbsdChild {
    input: Vec<u8>,
    out: usize,
    pid: u32,
}
struct Ending {
    pid: u32,
}
thread_local! {
    static ENDING: RefCell<Vec<Ending>> = const { RefCell::new(Vec::new()) };
}
impl AbsdChild {
    fn read_stdout(&mut self, buf: &mut [u8]) -> Result<Option<usize>, ()> {
        if self.input != b"GET" {
            return Ok(None);
        }
        let b = &b"answer"[self.out..];
        let n = b.len().min(3);
        buf[..n].copy_from_slice(&b[..n]);
        self.out += n;
        Ok(Some(n))
    }
    fn read_stderr(&mut self, _: &mut [u8]) -> Result<Option<usize>, ()> {
        Ok(Some(0))
    }
    fn write_stdin(&mut self, b: &[u8]) -> Result<Option<usize>, ()> {
        self.input.push(b[0]);
        Ok(Some(1))
    }
    fn close_stdin(&mut self) {}
    fn try_wait(&mut self) -> Result<Option<Exit>, ()> {
        Ok((self.out == 6).then_some(Exit::Code(0)))
    }
}
struct Config {
    active_id: u64,
}
struct Starts;
impl Starts {
    fn refusal(&self) -> Option<()> {
        None
    }
}
struct ServedOwner {
    configuration: Config,
    starts: RefCell<Starts>,
    offers: offers::Offers,
    programs: Vec<String>,
}
impl ServedOwner {
    fn start_task(
        &mut self,
        _: bool,
        argv: Vec<String>,
        paths: Vec<Mount>,
    ) -> Result<AbsdChild, ()> {
        assert_eq!(argv.len(), 1);
        assert!(argv[0].starts_with("/var/state/facts/service-"));
        assert_eq!(paths.len(), 1);
        let notes = argv[0].contains("notebook");
        assert_eq!(paths[0].1, notes);
        assert_eq!(
            paths[0].0,
            if notes {
                b"/home/operator/Services/notes".to_vec()
            } else {
                b"/home/operator/Services/public".to_vec()
            }
        );
        self.programs.extend(argv);
        Ok(AbsdChild {
            input: vec![],
            out: 0,
            pid: 1,
        })
    }
    fn new() -> Self {
        let mut o = offers::Offers::default();
        o.binding = Some(7);
        Self {
            offers: o,
            configuration: Config { active_id: 1 },
            starts: RefCell::new(Starts),
            programs: vec![],
        }
    }
    fn cmd(&mut self, s: &str) -> Result<String, String> {
        let s = if s.starts_with("start ") {
            format!("{} {}", s, "a".repeat(64))
        } else {
            s.into()
        };
        self.offers.command(
            s.replace(" ", "\0").as_bytes(),
            false,
            self.configuration.active_id,
        )
    }
}
trait Service {
    type Connection: Copy + Eq + std::fmt::Debug;
    type Listener: Copy;
    fn listen(&mut self, p: u16, n: usize) -> Result<Self::Listener, ()>;
    fn unlisten(&mut self, l: Self::Listener) -> Result<(), ()>;
    fn accept(&mut self, l: Self::Listener) -> Option<Self::Connection>;
    fn remote(&mut self, c: Self::Connection) -> Result<Option<([u8; 4], u16)>, ()>;
    fn abort(&mut self, c: Self::Connection) -> Result<(), ()>;
    fn close(&mut self, c: Self::Connection) -> Result<(), ()>;
    fn send(&mut self, c: Self::Connection, b: &[u8]) -> Result<usize, ()>;
    fn recv(&mut self, c: Self::Connection, b: &mut [u8]) -> Result<usize, NetError>;
}
#[derive(Default)]
struct Net {
    new: Option<u16>,
    peer: u8,
    closed: Vec<u16>,
    aborted: Vec<u16>,
    unbind: Vec<u16>,
    read: bool,
    sent: Vec<u8>,
    stall: bool,
    abort_error: bool,
    unlisten_error: bool,
    receive_error: bool,
}
impl Service for Net {
    type Connection = u16;
    type Listener = u16;
    fn listen(&mut self, p: u16, _: usize) -> Result<u16, ()> {
        Ok(p)
    }
    fn unlisten(&mut self, p: u16) -> Result<(), ()> {
        if self.unlisten_error {
            return Err(());
        }
        self.unbind.push(p);
        Ok(())
    }
    fn accept(&mut self, _: u16) -> Option<u16> {
        self.new.take()
    }
    fn remote(&mut self, _: u16) -> Result<Option<([u8; 4], u16)>, ()> {
        Ok(Some(([10, 1, 2, self.peer], 4567)))
    }
    fn abort(&mut self, c: u16) -> Result<(), ()> {
        if self.abort_error {
            return Err(());
        }
        self.aborted.push(c);
        Ok(())
    }
    fn close(&mut self, c: u16) -> Result<(), ()> {
        self.closed.push(c);
        Ok(())
    }
    fn send(&mut self, _: u16, b: &[u8]) -> Result<usize, ()> {
        if self.stall {
            return Ok(0);
        }
        self.sent.push(b[0]);
        Ok(1)
    }
    fn recv(&mut self, _: u16, b: &mut [u8]) -> Result<usize, NetError> {
        if self.receive_error {
            return Err(NetError::Failed);
        }
        if self.read {
            return Err(NetError::Finished);
        }
        self.read = true;
        b[..3].copy_from_slice(b"GET");
        Ok(3)
    }
}
#[test]
fn two_offers_isolate_stalls_and_retire_on_reconfiguration() {
    let mut s = ServedOwner::new();
    let mut notes = offers::Endpoint::new();
    let mut files = offers::Endpoint::new();
    for cmd in [
        "start public 80 10.1.2.3",
        "start public 9999 0.0.0.0",
        "start public 8000 8.8.8.8",
        "start ../x 8888 10.1.2.3",
    ] {
        assert!(s.cmd(cmd).is_err())
    }
    s.cmd("start notebook-a 8000 10.1.2.3").unwrap();
    assert!(s.cmd("start public 8000 10.1.2.3").is_err());
    s.cmd("start public 8001 10.1.2.3").unwrap();
    let mut net = Net {
        new: Some(1),
        peer: 4,
        ..Net::default()
    };
    notes.step(&mut s, &mut net, 0, Some(7));
    assert!(s.programs.is_empty());
    assert_eq!(net.aborted, [1]);
    net.peer = 3;
    net.new = Some(2);
    net.stall = true;
    for _ in 0..8 {
        notes.step(&mut s, &mut net, 0, Some(7))
    }
    net.new = Some(3);
    notes.step(&mut s, &mut net, 0, Some(7));
    assert_eq!(net.aborted, [1, 3]);
    net.stall = false;
    net.new = Some(4);
    net.read = false;
    for _ in 0..14 {
        files.step(&mut s, &mut net, 1, Some(7))
    }
    assert_eq!(net.closed, [4]);
    assert_eq!(net.sent, b"answer");
    s.configuration.active_id += 1;
    notes.step(&mut s, &mut net, 0, Some(7));
    files.step(&mut s, &mut net, 1, Some(7));
    assert_eq!(net.aborted, [1, 3, 2]);
    assert_eq!(net.unbind, [8000, 8001]);
    assert!(s.cmd("status").unwrap().contains("Uncertain   1"));
}
#[test]
fn link_replacement_fences_before_accept() {
    let mut s = ServedOwner::new();
    let mut ep = offers::Endpoint::new();
    let mut net = Net::default();
    s.cmd("start public 8000 10.1.2.3").unwrap();
    ep.step(&mut s, &mut net, 1, Some(7));
    net.new = Some(1);
    net.peer = 3;
    ep.step(&mut s, &mut net, 1, Some(8));
    assert_eq!(net.unbind, [8000]);
    assert!(s.programs.is_empty());
}

#[test]
fn failed_stop_operations_remain_pending_and_retry() {
    let mut s = ServedOwner::new();
    s.cmd("start public 8000 10.1.2.3").unwrap();
    let mut ep = offers::Endpoint::new();
    let mut net = Net {
        new: Some(1),
        peer: 3,
        ..Net::default()
    };
    ep.step(&mut s, &mut net, 1, Some(7));
    assert!(s.offers.busy());
    s.offers.revoke(true);
    net.abort_error = true;
    net.unlisten_error = true;
    ep.step(&mut s, &mut net, 1, Some(7));
    assert!(s.offers.busy());
    assert!(!s.offers.drained());
    assert!(net.aborted.is_empty());

    net.abort_error = false;
    net.unlisten_error = true;
    ep.step(&mut s, &mut net, 1, Some(7));
    assert_eq!(net.aborted, [1]);
    assert!(!s.offers.drained());
    assert!(net.unbind.is_empty());

    net.unlisten_error = false;
    ep.step(&mut s, &mut net, 1, Some(7));
    assert_eq!(net.unbind, [8000]);
    assert!(s.offers.drained());
}

#[test]
fn completed_worker_stays_active_until_its_ending_entry_retires() {
    let mut s = ServedOwner::new();
    s.cmd("start public 8000 10.1.2.3").unwrap();
    let mut ep = offers::Endpoint::new();
    let mut net = Net {
        new: Some(1),
        peer: 3,
        ..Net::default()
    };
    ep.step(&mut s, &mut net, 1, Some(7));
    ENDING.with(|list| list.borrow_mut().push(Ending { pid: 1 }));
    for _ in 0..20 {
        ep.step(&mut s, &mut net, 1, Some(7));
    }
    assert!(s.offers.busy());
    ENDING.with(|list| list.borrow_mut().clear());
    ep.step(&mut s, &mut net, 1, Some(7));
    assert!(!s.offers.busy());
}

#[test]
fn a_pending_abort_blocks_new_connections_and_restores_status() {
    let mut s = ServedOwner::new();
    s.cmd("start public 8000 10.1.2.3").unwrap();
    let mut ep = offers::Endpoint::new();
    let mut net = Net {
        new: Some(1),
        peer: 3,
        receive_error: true,
        abort_error: true,
        ..Net::default()
    };
    ep.step(&mut s, &mut net, 1, Some(7));
    assert!(s.offers.busy());
    net.new = Some(2);
    ep.step(&mut s, &mut net, 1, Some(7));
    assert_eq!(net.new, Some(2));
    ep.step(&mut s, &mut net, 1, Some(7));
    assert_eq!(net.new, Some(2));
    assert!(net.aborted.is_empty());
    let status = s.cmd("status").unwrap();
    assert!(status.contains("abort unfinished"), "{status}");

    net.abort_error = false;
    net.receive_error = false;
    for _ in 0..20 {
        ep.step(&mut s, &mut net, 1, Some(7));
    }
    assert_eq!(net.aborted, [1]);
    assert_eq!(net.new, None);
    let status = s.cmd("status").unwrap();
    assert!(status.contains("listening"), "{status}");
}

#[test]
fn filter_management_and_stop_are_distinct_boundaries() {
    let mut s = ServedOwner::new();
    s.offers.filtered = true;
    let start = "start public 9000 10.1.2.3";
    assert!(s.cmd(start).is_err());
    s.offers.filtered = false;
    s.offers.management_port = 9000;
    assert!(s.cmd(start).is_err());
    s.offers.management_port = 22;
    s.cmd(start).unwrap();
    let mut ep = offers::Endpoint::new();
    let mut net = Net {
        new: Some(1),
        peer: 3,
        ..Net::default()
    };
    ep.step(&mut s, &mut net, 1, Some(7));
    assert!(s.offers.busy());
    s.offers.revoke(true);
    assert!(!s.offers.drained());
    assert!(s.cmd(start).is_err());
    ep.step(&mut s, &mut net, 1, Some(7));
    assert_eq!(net.aborted, [1]);
    assert!(s.offers.drained());
    s.cmd(start).unwrap();
}
