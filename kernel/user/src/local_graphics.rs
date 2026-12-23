//! Physical side of the local foreground channel. Init retains seat authority.
use absd_abi::keyboard::{Event, Record};
use absd_user::{Error, KeyboardSession, Pipe, close};

pub enum Step {
    Live,
    OrderlyClose,
    Failed(&'static str),
}

pub struct Link {
    requests: u64,
    events: u64,
    child_requests: u64,
    child_events: u64,
    permit: u64,
    seat: Option<KeyboardSession>,
    claim_until: u64,
}

impl Link {
    pub fn open(
        mut split: impl FnMut() -> Result<(u64, u64), &'static str>,
    ) -> Result<Self, &'static str> {
        let mut link = Self {
            requests: 0,
            events: 0,
            child_requests: 0,
            child_events: 0,
            permit: 0,
            seat: None,
            claim_until: 0,
        };
        (link.requests, link.child_requests) = split()?;
        (link.child_events, link.events) = split()?;
        let permit = unsafe { absd_user::syscall3(0x7fd5, 0, 0, 0) };
        if permit <= 0 {
            return Err("local graphics display permit");
        }
        link.permit = permit as u64;
        Ok(link)
    }

    pub fn grants(&self) -> [u64; 3] {
        [self.permit, self.child_requests, self.child_events]
    }

    pub fn spawned(&mut self) {
        for handle in [
            &mut self.permit,
            &mut self.child_requests,
            &mut self.child_events,
        ] {
            let _ = close(core::mem::take(handle));
        }
    }

    pub fn active(&self) -> bool {
        self.seat
            .as_ref()
            .is_some_and(|seat| seat.reader().is_some())
    }

    fn advance_claim(&mut self) -> Option<u8> {
        let seat = self.seat.as_mut()?;
        if seat.reader().is_some() {
            return Some(1);
        }
        if seat.claim_pending() && seat.try_initial_claim().is_ok() {
            if seat.reader().is_some() {
                return Some(1);
            }
            if seat.claim_pending() {
                return None;
            }
        }
        self.seat.take();
        Some(2)
    }

    // Ack and edge writes share one FIFO. Reserve a full control cell and
    // invalidate the conversation on any partial publication.
    fn publish(&self, frame: [u8; 4], edge: bool) -> bool {
        let pipe = Pipe::from_raw(self.events);
        pipe.info()
            .is_ok_and(|info| info.readers == 1 && info.space >= if edge { 8 } else { 4 })
            && pipe.write_timeout(&frame, 1) == Ok(4)
    }

    pub fn step(&mut self, available: bool) -> Step {
        let requests = Pipe::from_raw(self.requests);
        let Ok(info) = requests.info() else {
            return Step::Failed("request pipe info");
        };
        if info.available != 0 {
            let mut operation = [0];
            if requests.read_timeout(&mut operation, 1) != Ok(1) {
                return Step::Failed("request read");
            }
            // The trusted worker writes this byte after draining its sessions.
            // Consume it even if the writer has already exited. Requests to
            // acquire or release custody still require a live peer.
            if operation[0] == 3 && self.seat.is_none() {
                return Step::OrderlyClose;
            }
            if info.writers == 0 {
                return Step::Failed("request writer closed");
            }
            let response;
            match operation[0] {
                1 if available && self.seat.is_none() => {
                    match KeyboardSession::start() {
                        Ok(seat) => {
                            // An idle keyboard may send no report at all.
                            // Reply before PhysicalSeat's 5000 tick timeout so
                            // lack of a baseline leaves the login usable.
                            self.claim_until = absd_user::time().saturating_add(2000);
                            self.seat = Some(seat);
                            response = self.advance_claim();
                        }
                        Err(_) => response = Some(2),
                    }
                }
                1 => response = Some(2),
                2 => {
                    self.seat.take();
                    response = Some(3);
                }
                _ => return Step::Failed("unknown request"),
            }
            if let Some(response) = response
                && !self.publish([response, 0, 0, 0], false)
            {
                return Step::Failed("request response");
            }
        } else if info.writers == 0 {
            return Step::Failed("idle request writer closed");
        }
        if self
            .seat
            .as_ref()
            .is_some_and(KeyboardSession::claim_pending)
        {
            if !available || absd_user::time() >= self.claim_until {
                self.seat.take();
                if !self.publish([2, 0, 0, 0], false) {
                    return Step::Failed("unavailable response");
                }
            } else if let Some(response) = self.advance_claim()
                && !self.publish([response, 0, 0, 0], false)
            {
                return Step::Failed("claim response");
            }
        }
        let Some(reader) = self.seat.as_ref().and_then(KeyboardSession::reader) else {
            return Step::Live;
        };
        let mut records = [[0; 64]; 4];
        match reader.read_records(&mut records) {
            Ok(count) => {
                for record in &records[..count] {
                    let Some(event) = Record::from_bytes(*record).ok().map(Record::event) else {
                        return Step::Failed("keyboard record");
                    };
                    let (kind, usage, modifiers) = match event {
                        Event::Press { usage, modifiers } => (4, usage, modifiers),
                        Event::Release { usage, modifiers } => (5, usage, modifiers),
                        Event::Sync(_) => continue,
                        Event::Lost { .. } => return self.lost(),
                    };
                    let [low, high] = usage.to_le_bytes();
                    if !self.publish([kind, low, high, modifiers], true) {
                        return self.lost();
                    }
                }
            }
            Err(Error::Again) => {}
            Err(_) => return self.lost(),
        }
        Step::Live
    }

    fn lost(&mut self) -> Step {
        self.seat.take();
        if self.publish([6, 0, 0, 0], false) {
            Step::Live
        } else {
            Step::Failed("loss response")
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.seat.take();
        for handle in [
            self.permit,
            self.requests,
            self.events,
            self.child_requests,
            self.child_events,
        ] {
            if handle != 0 {
                let _ = close(handle);
            }
        }
    }
}
