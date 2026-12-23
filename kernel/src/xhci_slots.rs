//! Software ownership under one xHCI requester. The slot table grants no DMA
//! authority. Its handles and endpoint masks constrain driver access.
use crate::xhci_ring::COMPLETION_CONTEXT_STATE_ERROR;

pub const SLOTS: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Handle {
    id: u8,
    generation: u64,
}

impl Handle {
    pub fn id(self) -> u8 {
        self.id
    }

    pub fn generation(self) -> u64 {
        self.generation
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    Keyboard,
    Mouse,
    IsoOut,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Consumer {
    Keyboard,
    Pointer,
    Pcm,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Free,
    Addressing,
    Configured(Class),
    Failed,
    Quarantined,
}

#[derive(Clone, Copy, Debug)]
struct RetiredTransfer {
    generation: u64,
    endpoint: u8,
    trb: u64,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    generation: u64,
    state: State,
    endpoints: u32,
    consumer: Option<Consumer>,
    retired_transfer: Option<RetiredTransfer>,
}

impl Entry {
    const FREE: Self = Self {
        generation: 0,
        state: State::Free,
        endpoints: 0,
        consumer: None,
        retired_transfer: None,
    };

    fn handle(&self, id: u8) -> Handle {
        Handle {
            id,
            generation: self.generation,
        }
    }

    fn release(&mut self) {
        // Every boot has finitely many device slots and commands. Refuse to
        // wrap even if a future caller removes the existing recovery budget.
        *self = Self {
            generation: self
                .generation
                .checked_add(1)
                .expect("xHCI slot generation"),
            retired_transfer: self.retired_transfer,
            ..Self::FREE
        };
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Service {
    Live,
    Failed,
    Quarantined,
}

#[derive(Debug)]
pub struct Table {
    limit: u8,
    service: Service,
    entries: [Entry; SLOTS],
}

impl Table {
    pub fn new(max_slots: u8) -> Self {
        Self {
            limit: max_slots.min(SLOTS as u8),
            service: Service::Live,
            entries: [Entry::FREE; SLOTS],
        }
    }

    pub fn available(&self) -> usize {
        self.entries[..usize::from(self.limit)]
            .iter()
            .filter(|e| e.state == State::Free)
            .count()
    }

    pub fn limit(&self) -> u8 {
        self.limit
    }

    pub fn quarantined(&self) -> bool {
        self.service == Service::Quarantined
    }

    fn index(&self, id: u8) -> Option<usize> {
        (id != 0 && id <= self.limit).then(|| usize::from(id - 1))
    }

    pub fn claim(&mut self, id: u8) -> Option<Handle> {
        let index = self.index(id)?;
        let entry = &mut self.entries[index];
        if self.service != Service::Live || entry.state != State::Free {
            return None;
        }
        entry.state = State::Addressing;
        Some(entry.handle(id))
    }

    fn entry(&self, handle: Handle) -> Option<&Entry> {
        let entry = &self.entries[self.index(handle.id)?];
        (matches!(entry.state, State::Addressing | State::Configured(_))
            && (cfg!(absd_mutant_xhci_ignore_slot_generation)
                || entry.generation == handle.generation)
            && self.service == Service::Live)
            .then_some(entry)
    }

    pub fn live(&self, handle: Handle) -> bool {
        self.entry(handle).is_some()
    }

    pub fn enable_endpoint(&mut self, handle: Handle, endpoint: u8) -> bool {
        if self.entry(handle).is_none() || !(1..32).contains(&endpoint) {
            return false;
        }
        self.entries[usize::from(handle.id - 1)].endpoints |= 1 << endpoint;
        true
    }

    pub fn bind(&mut self, handle: Handle, class: Class, consumer: Option<Consumer>) -> bool {
        if !self
            .entry(handle)
            .is_some_and(|entry| entry.state == State::Addressing)
        {
            return false;
        }
        let entry = &mut self.entries[usize::from(handle.id - 1)];
        entry.state = State::Configured(class);
        entry.consumer = consumer;
        true
    }

    /// Stop publishing input before submitting Stop Endpoint. The
    /// endpoint stays routable so already posted TDs can retire.
    pub fn fence_consumer(
        &mut self,
        handle: Handle,
        notify: impl FnOnce(Handle, Consumer),
    ) -> bool {
        if !self.live(handle) {
            return false;
        }
        if !cfg!(absd_mutant_xhci_keep_retiring_consumer)
            && let Some(consumer) = self.entries[usize::from(handle.id - 1)].consumer.take()
        {
            notify(handle, consumer);
        }
        true
    }

    /// Route a Transfer Event by its Slot ID and DCI before the selected
    /// endpoint checks its outstanding TD identity.
    pub fn route(&self, id: u8, endpoint: u8) -> Option<Handle> {
        let id = if cfg!(absd_mutant_xhci_route_first_slot) {
            1
        } else {
            id
        };
        let entry = &self.entries[self.index(id)?];
        let handle = entry.handle(id);
        if !(1..32).contains(&endpoint) || self.entry(handle)?.endpoints & (1 << endpoint) == 0 {
            return None;
        }
        Some(handle)
    }

    /// Retire one outstanding TD after its exact endpoint's successful Stop
    /// completion. xHCI 1.2 4.6.9 requires the forced Stopped event on 1.0+
    /// controllers; Appendix G.2 makes it optional only for 0.96. Proceeding
    /// without it after this matched Stop goes beyond that requirement solely
    /// under the owner's 2026-12-12 device-trust ruling. The tombstone lasts
    /// only until Disable Slot completes, so no successor event can match it.
    pub fn retire_transfer(&mut self, handle: Handle, endpoint: u8, trb: u64) -> bool {
        if cfg!(absd_mutant_xhci_require_stop_event)
            || self.entry(handle).is_none()
            || self.route(handle.id(), endpoint) != Some(handle)
        {
            return false;
        }
        self.entries[usize::from(handle.id - 1)].retired_transfer = Some(RetiredTransfer {
            generation: handle.generation,
            endpoint,
            trb,
        });
        true
    }

    /// Consume an allowed late event for a previously retired TD. Normal and
    /// short completions can precede the Stop receipt; Stopped, Stopped -
    /// Length Invalid and Stopped - Short Packet can follow it. Every other
    /// code remains an ambiguity for the caller to quarantine.
    pub fn take_stale_transfer(
        &mut self,
        id: u8,
        endpoint: u8,
        trb: u64,
        code: u8,
    ) -> Option<Handle> {
        if cfg!(absd_mutant_xhci_credit_stale_td)
            || !(matches!(code, 1 | 13 | 26..=28) || cfg!(absd_mutant_xhci_drop_stop_code_guard))
        {
            return None;
        }
        let entry = &mut self.entries[self.index(id)?];
        let retired = entry.retired_transfer?;
        if (!cfg!(absd_mutant_xhci_stale_after_reuse) && entry.generation != retired.generation)
            || retired.endpoint != endpoint
            || retired.trb != trb
        {
            return None;
        }
        entry.retired_transfer = None;
        Some(Handle {
            id,
            generation: retired.generation,
        })
    }

    /// Reserve one secondary slot after an ambiguity on its positively
    /// matched route. Other slots and the shared controller pool stay live;
    /// this slot can never be reclaimed or have its pages cleared for reuse.
    pub fn quarantine_slot(
        &mut self,
        handle: Handle,
        notify: impl FnOnce(Handle, Consumer),
    ) -> bool {
        let secondary = self.entry(handle).is_some_and(
            |entry| matches!(entry.state, State::Configured(class) if class != Class::Keyboard),
        );
        if !secondary {
            return false;
        }
        let entry = &mut self.entries[usize::from(handle.id - 1)];
        entry.state = State::Quarantined;
        if let Some(consumer) = entry.consumer.take() {
            notify(handle, consumer);
        }
        true
    }

    /// A Stop Endpoint refusal is slot-local only when its exact live slot and
    /// DCI are known and that DCI was independently observed Stopped or
    /// Halted. Context State Error also covers invalid slot states (xHCI 1.2
    /// 4.6.9), so the code alone cannot narrow scope. Command Ring Stopped,
    /// Command Aborted, every other code and every other operation remain
    /// controller-wide.
    pub fn command_fault(
        &self,
        owner: Handle,
        command: Command,
        code: u8,
        stopped: Option<u8>,
        halted: Option<u8>,
    ) -> FaultScope {
        let secondary = self.entry(owner).is_some_and(
            |entry| matches!(entry.state, State::Configured(class) if class != Class::Keyboard),
        );
        let local_stop = matches!(command, Command::Stop(endpoint)
            if (stopped == Some(endpoint) || halted == Some(endpoint))
                && self.route(owner.id, endpoint) == Some(owner));
        if secondary && code == COMPLETION_CONTEXT_STATE_ERROR && local_stop {
            FaultScope::Slot(owner)
        } else {
            FaultScope::Controller
        }
    }

    /// The scope of a failed Transfer Event completion. Only an event that
    /// this table routes to `owner`, a live secondary slot of the current
    /// generation, on that owner's own endpoint `dci` is confined to the
    /// slot, whose retirement then settles its DMA by command receipts.
    /// Anything else is outside every binding the driver holds and stays
    /// controller-wide: unrouted, stale-generation, another endpoint, the
    /// keyboard, or a slot already released.
    ///
    /// That retirement is device-reported: the device's own event word
    /// decides it, and the slot ID may later be reused on that word. This is
    /// acceptable only because the slot's pages stay inside this
    /// controller's own DMA domain, so a late write can reach no more than
    /// the same controller's next slot. It does not license reusing pages
    /// across PCI functions on a device's word. A Transfer Event carries no
    /// generation, so the ID stays unclaimable until Disable Slot completes
    /// (`finish`). Until then an event on the retiring route is still the
    /// slot's and stays slot-local. Before it, an exact allowed completion for
    /// the retired TD is consumed by `take_stale_transfer`. Disable Slot orders
    /// after every event already posted for the slot (xHCI 1.2 4.6.4), so its
    /// receipt clears the tombstone; every later event has no live route and
    /// is controller-wide.
    pub fn transfer_fault(&self, id: u8, endpoint: u8, owner: Handle, dci: u8) -> FaultScope {
        let secondary = self.entry(owner).is_some_and(
            |entry| matches!(entry.state, State::Configured(class) if class != Class::Keyboard),
        );
        if secondary && endpoint == dci && self.route(id, endpoint) == Some(owner) {
            FaultScope::Slot(owner)
        } else {
            FaultScope::Controller
        }
    }

    pub fn retirement(&self, handle: Handle) -> Option<Retirement> {
        Some(Retirement {
            handle,
            endpoints: self.entry(handle)?.endpoints,
            halted: 0,
            disabled: false,
        })
    }

    /// Commit a retirement only after all its commands have completed.
    /// The effects run before any subsequent claim can see a Free slot.
    pub fn finish(&mut self, retired: &Retirement, mut effect: impl FnMut(Effect)) -> bool {
        if !self.live(retired.handle) {
            return false;
        }
        if retired.command().is_some() && !cfg!(absd_mutant_xhci_reuse_unconfirmed_slot) {
            if cfg!(absd_mutant_xhci_clear_before_disable) {
                effect(Effect::ClearDcbaa(retired.handle.id));
            }
            return false;
        }
        effect(Effect::ClearDcbaa(retired.handle.id));
        effect(Effect::ZeroPages(retired.handle.id));
        let entry = &mut self.entries[usize::from(retired.handle.id - 1)];
        if !cfg!(absd_mutant_xhci_stale_after_reuse) {
            entry.retired_transfer = None;
        }
        entry.release();
        true
    }

    /// After controller stop, the drain can recognize work already
    /// published for failed slots while consumers remain fenced.
    pub fn stopped_endpoint(&self, id: u8, endpoint: u8) -> bool {
        self.index(id).is_some_and(|index| {
            let entry = &self.entries[index];
            entry.state == State::Failed
                && (1..32).contains(&endpoint)
                && entry.endpoints & (1 << endpoint) != 0
        })
    }

    pub fn fail(&mut self, notify: impl FnMut(Handle, Consumer)) {
        if self.service == Service::Live {
            self.service = Service::Failed;
            self.close(State::Failed, notify);
        }
    }

    /// A terminal controller fault invalidates every handle and publishes
    /// each consumer's closure exactly once. Even unused slots stay closed.
    pub fn quarantine(&mut self, notify: impl FnMut(Handle, Consumer)) {
        self.service = Service::Quarantined;
        self.close(State::Quarantined, notify);
    }

    fn close(&mut self, state: State, mut notify: impl FnMut(Handle, Consumer)) {
        for (index, entry) in self.entries.iter_mut().enumerate() {
            if entry.state != State::Free && entry.state != State::Quarantined {
                entry.state = state;
            }
            if let Some(consumer) = entry.consumer.take() {
                notify(entry.handle(index as u8 + 1), consumer);
            }
        }
    }

    /// The pre-existing uncontained successor calls this only after the
    /// whole controller has cleanly stopped, drained and completed HCRST.
    pub fn reset_confirmed(&mut self) {
        assert!(!self.quarantined());
        self.service = Service::Live;
        for entry in &mut self.entries {
            if entry.state != State::Free {
                entry.release();
            }
            entry.retired_transfer = None;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Stop(u8),
    /// Reset Endpoint, for an endpoint the device halted. Stop Endpoint on
    /// a Halted endpoint fails with Context State Error (xHCI 1.2 4.6.9);
    /// Reset Endpoint moves it from Halted to Stopped (4.6.8), so its
    /// receipt stands in for that endpoint's Stop receipt.
    Reset(u8),
    Disable,
}

/// Recovery no broader than the affected resource, never narrower than the
/// uncertainty: one secondary slot's retirement, or the whole controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultScope {
    Slot(Handle),
    Controller,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    ClearDcbaa(u8),
    ZeroPages(u8),
}

#[derive(Debug)]
pub struct Retirement {
    handle: Handle,
    endpoints: u32,
    /// The subset of `endpoints` a device-reported halt left Halted.
    halted: u32,
    disabled: bool,
}

impl Retirement {
    /// A stream already stopped this endpoint and has not rung its
    /// doorbell since. Other endpoints still require their own receipts.
    pub fn endpoint_already_stopped(&mut self, endpoint: u8) {
        self.endpoints &= !(1 << endpoint);
        self.halted &= !(1 << endpoint);
    }

    /// A completion on this endpoint's outstanding TD reported a halting
    /// device error. Its receipt becomes a Reset Endpoint in place of the
    /// Stop Endpoint. Refused once the endpoint's receipt is confirmed.
    /// The caller must not mark the endpoint of a command already issued:
    /// that command's own receipt decides it.
    pub fn endpoint_halted(&mut self, endpoint: u8) -> bool {
        if endpoint >= 32 || self.endpoints & (1 << endpoint) == 0 {
            return false;
        }
        self.halted |= 1 << endpoint;
        true
    }

    /// A halt on the DCI of an in-flight Stop is a valid observation for
    /// judging its receipt. Keep the issued command intact. A halt on a DCI
    /// that still needs a future Stop instead changes that future command.
    pub fn observe_halt_during_command(&mut self, endpoint: u8) -> bool {
        self.command() == Some(Command::Stop(endpoint)) || self.endpoint_halted(endpoint)
    }

    pub fn command(&self) -> Option<Command> {
        if self.endpoints != 0 {
            let endpoint = self.endpoints.trailing_zeros() as u8;
            Some(if self.halted & (1 << endpoint) != 0 {
                Command::Reset(endpoint)
            } else {
                Command::Stop(endpoint)
            })
        } else if !self.disabled {
            Some(Command::Disable)
        } else {
            None
        }
    }

    /// An ISO Stop/Reset receipt is usable for slot retirement only after
    /// the Stop/Set TR Dequeue sequence reinitialized its transfer queue.
    pub fn confirm_drained(&mut self, outstanding: bool) -> bool {
        if outstanding {
            return false;
        }
        self.confirm();
        true
    }

    /// Call only after the outstanding command's successful matching
    /// completion and after consuming all related transfer events.
    /// A timeout or refusal leaves the plan uncommitted.
    pub fn confirm(&mut self) {
        match self.command().expect("outstanding xHCI retirement command") {
            Command::Stop(endpoint) | Command::Reset(endpoint) => {
                self.endpoints &= !(1 << endpoint);
                self.halted &= !(1 << endpoint);
            }
            Command::Disable => self.disabled = true,
        }
    }
}

#[cfg(test)]
mod tests;
