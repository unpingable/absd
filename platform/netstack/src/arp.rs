//! A bounded ARP cache (RFC 826, RFC 1122 2.3.2.1/2.3.2.2) with a bounded
//! queue of frames waiting for resolution.
//!
//! Policy: an entry is created only when this host asks (an outbound frame
//! of its own needs the address) or when a request names this host as
//! target (RFC 826 "am I the target?"); unsolicited traffic otherwise only
//! refreshes an existing entry. Entries this host resolved for itself are
//! *own*. An entry created by inbound traffic may evict only another such
//! entry (least recently used first), never an own entry or a resolution in
//! progress, so a flood of strangers cannot evict the gateway or cancel this
//! host's own resolutions; when nothing is evictable it is refused. Resolved
//! entries expire after a fixed lifetime and are re-resolved on next use.

use alloc::vec::Vec;

use crate::{Drop, Limits};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Resolved { mac: [u8; 6], expires_ms: u64 },
    Incomplete { attempts: u8, retry_ms: u64 },
}

#[derive(Debug)]
struct Entry<K, F> {
    ip: K,
    state: State,
    used_ms: u64,
    /// Resolved for this host's own traffic (protected from inbound churn).
    own: bool,
    /// Whole frames whose destination MAC is filled in on resolution.
    queued: Vec<F>,
}

/// Keyed by IPv4 address for ARP and by IPv6 address for Neighbor
/// Discovery (RFC 4861 7.3): the same bounded life, retries and queue.
#[derive(Debug)]
pub struct Cache<K = [u8; 4], F = Vec<u8>> {
    entries: Vec<Entry<K, F>>,
    limits: Limits,
    queued: usize,
}

/// What a timer pass produced.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tick<K = [u8; 4]> {
    /// Addresses to ask for again now.
    pub retries: Vec<K>,
    /// Queued frames dropped because resolution gave up.
    pub abandoned: usize,
}

impl<K: Copy + Eq, F: AsMut<[u8]>> Cache<K, F> {
    pub fn new(limits: Limits) -> Self {
        Self {
            entries: Vec::with_capacity(limits.arp_entries),
            limits,
            queued: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Frames waiting for an address, across all entries.
    pub fn queued(&self) -> usize {
        self.queued
    }

    fn position(&self, ip: K) -> Option<usize> {
        self.entries.iter().position(|entry| entry.ip == ip)
    }

    /// A resolved, unexpired address; an expired entry is removed. `own`
    /// marks the entry as serving this host's own traffic.
    pub fn lookup(&mut self, ip: K, now_ms: u64, own: bool) -> Option<[u8; 6]> {
        let index = self.position(ip)?;
        match self.entries[index].state {
            State::Resolved { mac, expires_ms } if now_ms < expires_ms => {
                self.entries[index].used_ms = now_ms;
                self.entries[index].own |= own;
                Some(mac)
            }
            State::Resolved { .. } => {
                self.entries.swap_remove(index);
                None
            }
            State::Incomplete { .. } => None,
        }
    }

    /// Whether this host is waiting for `ip`.
    pub fn incomplete(&self, ip: K) -> bool {
        self.position(ip)
            .is_some_and(|index| matches!(self.entries[index].state, State::Incomplete { .. }))
    }

    fn room(&mut self, own: bool) -> Result<(), Drop> {
        if self.entries.len() < self.limits.arp_entries {
            return Ok(());
        }
        let victim = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| matches!(entry.state, State::Resolved { .. }))
            .filter(|(_, entry)| own || !entry.own)
            .min_by_key(|(_, entry)| entry.used_ms)
            .map(|(index, _)| index)
            .ok_or(Drop::ArpCacheFull)?;
        self.entries.swap_remove(victim);
        Ok(())
    }

    /// Records `ip` at `mac`. An existing entry (resolved or incomplete) is
    /// updated; a new one is created only when `create`. Returns the frames
    /// that were waiting, destination filled in, in their queued order.
    pub fn update(
        &mut self,
        ip: K,
        mac: [u8; 6],
        now_ms: u64,
        create: bool,
    ) -> Result<Vec<F>, Drop> {
        let expires_ms = now_ms.saturating_add(self.limits.arp_lifetime_ms);
        if let Some(index) = self.position(ip) {
            let entry = &mut self.entries[index];
            entry.state = State::Resolved { mac, expires_ms };
            entry.used_ms = now_ms;
            let mut frames = core::mem::take(&mut entry.queued);
            self.queued -= frames.len();
            for frame in &mut frames {
                frame.as_mut()[..6].copy_from_slice(&mac);
            }
            return Ok(frames);
        }
        if create {
            self.room(false)?;
            self.entries.push(Entry {
                ip,
                state: State::Resolved { mac, expires_ms },
                used_ms: now_ms,
                own: false,
                queued: Vec::new(),
            });
        }
        Ok(Vec::new())
    }

    /// Reserve one startup resolution without a payload or automatic retries.
    /// Never evict another entry or join an outstanding request.
    pub(crate) fn probe_once(&mut self, ip: K, now_ms: u64, until: u64) -> bool {
        if until <= now_ms || !self.entries.is_empty() || self.limits.arp_entries == 0 {
            return false;
        }
        self.entries.push(Entry {
            ip, own: true,
            state: State::Incomplete { attempts: self.limits.arp_attempts, retry_ms: until },
            used_ms: now_ms,
            queued: Vec::new(),
        });
        true
    }

    /// Holds `frame` until `ip` resolves. `Ok(true)` means a new entry was
    /// made and the caller sends the first request now.
    pub fn hold(&mut self, ip: K, frame: F, now_ms: u64) -> Result<bool, Drop> {
        if self.queued >= self.limits.arp_queue_total {
            return Err(Drop::ArpQueueFull);
        }
        if let Some(index) = self.position(ip) {
            let entry = &mut self.entries[index];
            if entry.queued.len() >= self.limits.arp_queue_per_entry {
                return Err(Drop::ArpQueueFull);
            }
            entry.queued.push(frame);
            self.queued += 1;
            return Ok(false);
        }
        self.room(true)?;
        self.entries.push(Entry {
            ip,
            own: true,
            state: State::Incomplete {
                attempts: 1,
                retry_ms: now_ms.saturating_add(self.limits.arp_retry_ms),
            },
            used_ms: now_ms,
            queued: alloc::vec![frame],
        });
        self.queued += 1;
        Ok(true)
    }

    /// Discard selected datagrams without resetting a shared neighbor's
    /// retry budget or dropping frames from other senders.
    pub(crate) fn retain_frames(&mut self, keep: impl Fn(&F) -> bool) {
        for entry in &mut self.entries {
            let old = entry.queued.len();
            entry.queued.retain(&keep);
            self.queued -= old - entry.queued.len();
        }
    }

    /// Retries due requests and abandons resolutions out of attempts.
    pub fn tick(&mut self, now_ms: u64) -> Tick<K> {
        let mut tick = Tick { retries: Vec::new(), abandoned: 0 };
        let mut index = 0;
        while index < self.entries.len() {
            let entry = &mut self.entries[index];
            match entry.state {
                State::Incomplete { attempts, retry_ms } if now_ms >= retry_ms => {
                    if attempts >= self.limits.arp_attempts {
                        tick.abandoned += entry.queued.len();
                        self.queued -= entry.queued.len();
                        self.entries.swap_remove(index);
                        continue;
                    }
                    entry.state = State::Incomplete {
                        attempts: attempts + 1,
                        retry_ms: now_ms.saturating_add(self.limits.arp_retry_ms),
                    };
                    tick.retries.push(entry.ip);
                }
                State::Resolved { expires_ms, .. } if now_ms >= expires_ms => {
                    self.entries.swap_remove(index);
                    continue;
                }
                _ => {}
            }
            index += 1;
        }
        tick
    }

    /// The earliest retry deadline, if any resolution is outstanding.
    pub fn poll_at(&self) -> Option<u64> {
        self.entries
            .iter()
            .filter_map(|entry| match entry.state {
                State::Incomplete { retry_ms, .. } => Some(retry_ms),
                State::Resolved { .. } => None,
            })
            .min()
    }

    /// Forgets everything (link loss); returns the queued frames dropped.
    pub fn flush(&mut self) -> usize {
        let dropped = self.queued;
        self.entries.clear();
        self.queued = 0;
        dropped
    }
}
