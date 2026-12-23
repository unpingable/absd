//! One bounded local diagnostic. Queue retirement is specific to this request.
use super::{Engine, wire};
use absd_net::serve::{EchoStatus, LocalEcho};

pub(super) struct Flight {
    id: u64,
    peer: [u8; 4],
    packet: [u8; 40],
    until: u64,
    submitted: Option<u64>,
    elapsed: Option<u64>,
}

impl Flight {
    pub(super) fn matches(&self, frame: &[u8]) -> bool {
        frame.get(12..14) == Some(&[8, 0][..])
            && frame.get(23) == Some(&1)
            && frame.get(30..34) == Some(&self.peer[..])
            && frame.get(34..) == Some(&self.packet[..])
    }

    pub(super) fn submit(&mut self, frame: &[u8], now: u64) {
        if self.matches(frame) && now < self.until && self.submitted.is_none() {
            self.submitted = Some(now);
        }
    }

    pub(super) fn receive(&mut self, ip: &wire::Ipv4<'_>, now: u64) -> bool {
        let Some(sent) = self.submitted else {
            return false;
        };
        if self.elapsed.is_some()
            || ip.source != self.peer
            || now < sent
            || now >= self.until
            || ip.payload.get(4..) != Some(&self.packet[4..])
        {
            return false;
        }
        self.elapsed = Some(now - sent);
        true
    }
}

impl Engine {
    fn clear_echo(&mut self) {
        if let Some(f) = self.flight.take() {
            self.arp.retain_frames(|frame| !f.matches(&frame.bytes));
            self.tx.retain(|frame| !f.matches(&frame.bytes));
        }
    }

    pub(crate) fn echo_busy(&self) -> bool {
        self.flight.is_some()
    }

    pub(crate) fn expire_echo(&mut self, now: u64) {
        if now < self.clock_ms {
            self.clear_echo();
            self.completed_echo = None;
        } else if let Some(f) = &self.flight
            && now >= f.until
        {
            self.completed_echo = Some((
                f.id,
                f.elapsed.map_or(EchoStatus::NoReply, EchoStatus::Reply),
            ));
            self.clear_echo();
        }
    }

    pub(crate) fn local_echo(&mut self, op: LocalEcho, now: u64, random: [u8; 36]) -> EchoStatus {
        use EchoStatus::*;
        if now < self.clock_ms {
            self.expire_echo(now);
            return Unavailable;
        }
        match op {
            LocalEcho::Start { id, peer, until } => {
                self.expire_echo(now);
                if self.flight.is_some()
                    || until <= now
                    || until - now > 2000
                    || !self.config.on_link(peer)
                    || self.route(peer) != Ok(crate::NextHop::OnLink(peer))
                {
                    return Unavailable;
                }
                let mut packet = [0; 40];
                wire::write_icmp(&mut packet, 8, 0, random[..4].try_into().unwrap(), &random[4..]);
                if self.queue_echo(peer, &packet, now).is_err() {
                    return Unavailable;
                }
                self.flight = Some(Flight {
                    id,
                    peer,
                    packet,
                    until,
                    submitted: None,
                    elapsed: None,
                });
                Pending
            }
            LocalEcho::Observe(id) | LocalEcho::Cancel(id) => {
                if let Some((owner, result)) = self.completed_echo
                    && owner == id
                {
                    self.completed_echo = None;
                    return result;
                }
                let Some(f) = self.flight.as_ref().filter(|f| f.id == id) else {
                    return Unavailable;
                };
                let result = if matches!(op, LocalEcho::Cancel(_)) {
                    Unavailable
                } else if let Some(ms) = f.elapsed {
                    Reply(ms)
                } else if now >= f.until {
                    NoReply
                } else {
                    return Pending;
                };
                self.clear_echo();
                result
            }
        }
    }
}
