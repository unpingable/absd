//! Explicit, boot-local offers. Only the existing network owner handles TCP.
//! One active request per offer. Workers inherit pipes and one scoped data mount.
use super::*;
use std::net::Ipv4Addr;

#[derive(Clone, Copy)]
struct Grant {
    local: bool,
    config: u64,
    network: u64,
    peer: Ipv4Addr,
    port: u16,
    program: &'static str,
    pin: [u8; 32],
}
#[derive(Default)]
struct Control {
    grant: Option<Grant>,
    status: &'static str,
    listening: bool,
    active: bool,
    worker: Option<u32>,
    started: u64,
    completed: u64,
    refused: u64,
    uncertain: u64,
}

#[derive(Default)]
pub(super) struct Offers {
    pub(super) binding: Option<u64>,
    pub(super) management_port: u16,
    pub(super) filtered: bool,
    slots: [Control; 2],
}

impl Offers {
    pub(super) fn drained(&self) -> bool {
        self.slots
            .iter()
            .all(|s| s.grant.is_none() && !s.active && !s.listening)
    }
    pub(super) fn busy(&self) -> bool {
        self.slots.iter().any(|s| s.active)
    }

    pub(super) fn revoke(&mut self, remote_only: bool) {
        for slot in &mut self.slots {
            if slot.grant.is_some_and(|g| !remote_only || !g.local) {
                slot.grant = None;
                slot.status = "fenced";
            }
        }
    }

    pub(super) fn command(
        &mut self,
        raw: &[u8],
        local: bool,
        config: u64,
    ) -> Result<String, String> {
        let words = std::str::from_utf8(raw)
            .map_err(|_| "Invalid offer.")?
            .split('\0')
            .collect::<Vec<_>>();
        const HELP: &str = "Use svc offer status | start notebook-a|notebook-b|public PORT PEER SHA256 | stop notes|public.";
        match words.as_slice() {
            ["status"] => {
                let mut text = String::new();
                for (name, s) in ["notes", "public"].iter().zip(&self.slots) {
                    let state = if s.status.is_empty() { "off" } else { s.status };
                    text += &format!("{name}  {state}\n");
                    if let Some(g) = s.grant {
                        text += &format!(
                            "  Program     {}\n  TCP port    {}\n  Allow from  {}\n",
                            g.program, g.port, g.peer
                        );
                    }
                    text += &format!(
                        "  Listening   {}\n  Active      {} of 1\n  Boot totals\n  Started     {}\n  Responses   {} queued\n  Refused     {}\n  Uncertain   {}\n\n",
                        s.listening,
                        u8::from(s.active),
                        s.started,
                        s.completed,
                        s.refused,
                        s.uncertain
                    );
                }
                Ok(text)
            }
            ["stop", name] => {
                let i = match *name {
                    "notes" => 0,
                    "public" => 1,
                    _ => return Err(HELP.into()),
                };
                let s = &mut self.slots[i];
                s.grant = None;
                s.status = "stopping";
                Ok("Stop requested. Check svc offer status before replacing files.\n".into())
            }
            ["start", name, port, peer, digest] => {
                let (i, program) = match *name {
                    "notebook-a" => (0, "notebook-a"),
                    "notebook-b" => (0, "notebook-b"),
                    "public" => (1, "absd_publish"),
                    _ => return Err(HELP.into()),
                };
                if self.filtered {
                    return Err("Network filter permits only the management listener.".into());
                }
                let network = self.binding.ok_or("No active network binding.")?;
                let port = port
                    .parse::<u16>()
                    .ok()
                    .filter(|p| (1024..49152).contains(p))
                    .ok_or("Choose a port from 1024 through 49151.")?;
                if port == self.management_port {
                    return Err("Port reserved for SSH.".into());
                }
                let peer = peer
                    .parse::<Ipv4Addr>()
                    .ok()
                    .filter(Ipv4Addr::is_private)
                    .ok_or("Specify one private IPv4 client.")?;
                if self
                    .slots
                    .iter()
                    .any(|s| s.grant.is_some_and(|g| g.port == port))
                {
                    return Err("Port already requested.".into());
                }
                let s = &mut self.slots[i];
                if s.grant.is_some() || s.listening || s.active {
                    return Err("Stop the current offer first.".into());
                }
                if digest.len() != 64 || !digest.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err("Supply the trusted worker SHA-256.".into());
                }
                let mut pin = [0u8; 32];
                for (i, b) in pin.iter_mut().enumerate() {
                    *b = u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16).unwrap()
                }
                offer_image::install(program, pin)?;
                s.grant = Some(Grant {
                    pin,
                    local,
                    config,
                    network,
                    peer,
                    port,
                    program,
                });
                s.status = "starting";
                Ok("Start requested. Check svc offer status and make a client request.\n".into())
            }
            _ => Err(HELP.into()),
        }
    }
}

struct Request<C> {
    socket: C,
    child: AbsdChild,
    since: std::time::Instant,
    input: Vec<u8>,
    output: Vec<u8>,
    received: usize,
    sent: usize,
    eof: bool,
    exited: bool,
    stdout_done: bool,
}

impl<C: Copy> Request<C> {
    fn step(&mut self, stack: &mut impl Service<Connection = C>) -> Result<bool, ()>
    where
        C: Eq + std::fmt::Debug,
    {
        if self.since.elapsed().as_secs() >= 30 {
            return Err(());
        }
        let mut buf = [0; 4096];
        if self.output.is_empty() && self.sent == 0 && !self.eof && !self.exited {
            if self.input.is_empty() {
                match stack.recv(self.socket, &mut buf) {
                    Ok(n) => {
                        self.received += n;
                        if self.received > 16384 {
                            return Err(());
                        }
                        self.input.extend_from_slice(&buf[..n]);
                    }
                    Err(absd_net::NetError::Finished) => {
                        self.eof = true;
                        self.child.close_stdin();
                    }
                    Err(_) => return Err(()),
                }
            }
            if !self.input.is_empty() {
                if let Ok(Some(n)) = self.child.write_stdin(&self.input) {
                    self.input.drain(..n);
                }
            }
        }
        if !self.stdout_done && self.output.is_empty() {
            match self.child.read_stdout(&mut buf).map_err(|_| ())? {
                Some(0) => self.stdout_done = true,
                Some(n) => self.output.extend_from_slice(&buf[..n]),
                None => {}
            }
        }
        if !self.output.is_empty() {
            if self.sent + self.output.len() > 1024 * 1024 {
                return Err(());
            }
            let n = stack.send(self.socket, &self.output).map_err(|_| ())?;
            self.sent += n;
            self.output.drain(..n);
        }
        // Drain worker diagnostics separately. Never reflect them to the peer.
        let _ = self.child.read_stderr(&mut buf);
        if !self.exited {
            match self.child.try_wait().map_err(|_| ())? {
                None => {}
                Some(Exit::Code(0)) => self.exited = true,
                Some(_) => return Err(()),
            }
        }
        if self.exited && self.stdout_done && self.output.is_empty() {
            return if self.sent == 0 { Err(()) } else { Ok(true) };
        }
        Ok(false)
    }
}

pub(super) struct Endpoint<S: Service> {
    listener: Option<S::Listener>,
    request: Option<Request<S::Connection>>,
    abandoned: Option<(S::Connection, bool)>,
}
impl<S: Service> Endpoint<S> {
    pub(super) fn new() -> Self {
        Self {
            listener: None,
            request: None,
            abandoned: None,
        }
    }

    fn abort(&mut self, stack: &mut S, socket: S::Connection, uncertain: bool, s: &mut Control) {
        if stack.abort(socket).is_ok() {
            if uncertain {
                s.uncertain += 1;
            }
        } else {
            self.abandoned = Some((socket, uncertain));
            s.active = true;
            s.status = "abort unfinished";
        }
    }
    pub(super) fn step(
        &mut self,
        owner: &mut ServedOwner,
        stack: &mut S,
        index: usize,
        binding: Option<u64>,
    ) {
        let s = &mut owner.offers.slots[index];
        if let Some((socket, uncertain)) = self.abandoned {
            if stack.abort(socket).is_ok() {
                self.abandoned = None;
                if uncertain {
                    s.uncertain += 1;
                }
            } else {
                s.active = true;
                s.status = "abort unfinished";
                return;
            }
        }
        let current = s
            .grant
            .filter(|g| binding == Some(g.network) && g.config == owner.configuration.active_id);
        let Some(g) = current else {
            if s.grant.take().is_some() {
                s.status = "configuration or link changed"
            }
            if let Some(req) = self.request.take() {
                self.abort(stack, req.socket, true, s);
            }
            if let Some(l) = self.listener {
                match stack.unlisten(l) {
                    Ok(()) => {
                        self.listener = None;
                        s.listening = false;
                    }
                    Err(_) => {
                        s.listening = true;
                        s.status = "unlisten unfinished";
                    }
                }
            } else {
                s.listening = false;
            }
            s.active = self.abandoned.is_some()
                || (s.active
                    && match s.worker {
                        Some(pid) => ENDING.with(|list| list.borrow().iter().any(|end| end.pid == pid)),
                        None => task::Supervisor::retiring(),
                    });
            if !s.active {
                s.worker = None;
            }
            if matches!(s.status, "stopping" | "abort unfinished" | "unlisten unfinished")
                && !s.active
                && !s.listening
            {
                s.status = "off"
            }
            return;
        };
        if s.status == "abort unfinished" {
            s.status = "listening";
        }
        let listener = match self.listener {
            Some(l) => l,
            None => match stack.listen(g.port, 1) {
                Ok(l) => {
                    self.listener = Some(l);
                    s.listening = true;
                    s.status = "listening";
                    l
                }
                Err(_) => {
                    s.status = "listen failed";
                    s.grant = None;
                    return;
                }
            },
        };
        if let Some((done, socket)) = self.request.as_mut().map(|req| (req.step(stack), req.socket)) {
            match done {
                Ok(false) => {}
                done => {
                    if done == Ok(true) && stack.close(socket).is_ok() {
                        s.completed += 1;
                        s.status = "listening";
                    } else {
                        self.abort(stack, socket, true, s);
                        if self.abandoned.is_none() {
                            s.status = "request interrupted";
                        }
                    }
                    self.request = None;
                }
            }
        }
        s.active = self.request.is_some()
            || self.abandoned.is_some()
            || (s.active
                && match s.worker {
                    Some(pid) => ENDING.with(|list| list.borrow().iter().any(|end| end.pid == pid)),
                    None => task::Supervisor::retiring(),
                });
        if !s.active {
            s.worker = None;
        }
        if self.abandoned.is_some() {
            return;
        }
        let Some(socket) = stack.accept(listener) else {
            return;
        };
        if s.active
            || !matches!(stack.remote(socket),Ok(Some((peer,_))) if peer==g.peer.octets())
            || owner.starts.borrow().refusal().is_some()
            || !fsd_client::private_channel_active()
        {
            self.abort(stack, socket, false, s);
            s.refused += 1;
            return;
        }
        if !offer_image::current(g.program, g.pin) {
            self.abort(stack, socket, false, s);
            s.refused += 1;
            s.grant = None;
            s.status = "worker changed, recheck installation";
            return;
        }
        let program = offer_image::path(g.program);
        let dir = if index == 0 {
            "/home/operator/Services/notes"
        } else {
            "/home/operator/Services/public"
        };
        let grants = vec![Mount::new(dir.as_bytes(), index == 0)];
        let child = owner.start_task(g.local, vec![program], grants);
        let s = &mut owner.offers.slots[index];
        match child {
            Err(_) => {
                self.abort(stack, socket, true, s);
                // Construction can fail after the child starts.
                s.active = self.abandoned.is_some() || task::Supervisor::retiring();
                s.status = "worker launch failed";
            }
            Ok(child) => {
                s.active = true;
                s.worker = Some(child.pid);
                s.started += 1;
                self.request = Some(Request {
                    socket,
                    child,
                    since: std::time::Instant::now(),
                    input: Vec::new(),
                    output: Vec::new(),
                    received: 0,
                    sent: 0,
                    eof: false,
                    exited: false,
                    stdout_done: false,
                });
            }
        }
    }
}
