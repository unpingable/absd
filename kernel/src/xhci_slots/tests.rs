use super::*;
extern crate std;
use std::vec::Vec;

#[test]
fn capacity_is_the_bounded_hardware_limit_and_live_ids_cannot_be_reclaimed() {
    let mut slots = Table::new(2);
    assert_eq!(slots.limit(), 2);
    assert_eq!(Table::new(32).limit(), 4);
    assert!(slots.claim(0).is_none());
    assert!(slots.claim(3).is_none());
    let one = slots.claim(1).unwrap();
    let two = slots.claim(2).unwrap();
    assert_ne!(one, two);
    assert!(slots.claim(1).is_none());
    assert!(slots.claim(2).is_none());
}

fn bind(slots: &mut Table, id: u8, endpoint: u8) -> Handle {
    let handle = slots.claim(id).unwrap();
    assert!(slots.enable_endpoint(handle, 1));
    assert!(slots.enable_endpoint(handle, endpoint));
    assert!(slots.bind(handle, Class::Keyboard, Some(Consumer::Keyboard)));
    handle
}

#[test]
fn transfer_uses_its_slot_and_configured_endpoint() {
    let mut slots = Table::new(4);
    let one = bind(&mut slots, 1, 3);
    let two = bind(&mut slots, 2, 5);
    assert_eq!(slots.route(1, 1), Some(one));
    assert_eq!(slots.route(2, 5), Some(two));
    for (id, endpoint) in [(0, 1), (5, 1), (3, 1), (1, 5), (2, 3), (2, 0), (2, 32)] {
        assert_eq!(
            slots.route(id, endpoint),
            None,
            "slot {id} endpoint {endpoint}"
        );
    }
}

#[test]
fn stops_each_endpoint_and_confirms_disable_before_clear_zero_and_reuse() {
    let mut slots = Table::new(4);
    let old = bind(&mut slots, 2, 5);
    let mut seen = Vec::new();
    let mut retire = slots.retirement(old).unwrap();
    while let Some(command) = retire.command() {
        seen.push(command);
        assert!(!slots.finish(&retire, |_| panic!("cleared before confirmation")));
        assert!(slots.claim(2).is_none());
        retire.confirm();
    }
    assert_eq!(seen, [Command::Stop(1), Command::Stop(5), Command::Disable]);
    let mut effects = Vec::new();
    assert!(slots.finish(&retire, |effect| effects.push(effect)));
    assert_eq!(effects, [Effect::ClearDcbaa(2), Effect::ZeroPages(2)]);
    let fresh = slots.claim(2).unwrap();
    assert_ne!(fresh, old);
    assert!(!slots.live(old));
    assert!(slots.live(fresh));
    assert!(slots.retirement(old).is_none());
    assert!(!slots.finish(&retire, |_| panic!("stale retirement changed hardware")));
}

#[test]
fn any_unconfirmed_command_quarantines_all_and_notifies_each_consumer_once() {
    for fail_at in 0..3 {
        let mut slots = Table::new(4);
        let one = bind(&mut slots, 1, 3);
        let two = bind(&mut slots, 2, 5);
        let mut retirement = slots.retirement(two).unwrap();
        for _ in 0..fail_at {
            retirement.confirm();
        }
        let mut notified = Vec::new();
        slots.quarantine(|handle, consumer| notified.push((handle, consumer)));
        slots.quarantine(|_, _| panic!("duplicate notification"));
        assert_eq!(
            notified,
            [(one, Consumer::Keyboard), (two, Consumer::Keyboard)]
        );
        assert!(slots.quarantined());
        assert!(!slots.live(one) && !slots.live(two));
        assert!(slots.claim(2).is_none());
        assert!(slots.claim(3).is_none());
        assert!(slots.route(1, 3).is_none());
        assert!(!slots.finish(&retirement, |_| panic!("unconfirmed stop cleared storage")));
    }
}

#[test]
fn controller_stop_fences_consumers_before_draining_all_configured_endpoints() {
    let mut slots = Table::new(4);
    let one = bind(&mut slots, 1, 3);
    let two = bind(&mut slots, 2, 5);
    let mut notified = Vec::new();
    slots.fail(|handle, consumer| notified.push((handle, consumer)));
    assert_eq!(
        notified,
        [(one, Consumer::Keyboard), (two, Consumer::Keyboard)]
    );
    assert!(slots.claim(3).is_none());
    assert!(slots.route(1, 3).is_none());
    assert!(slots.stopped_endpoint(1, 3));
    assert!(slots.stopped_endpoint(2, 5));
    assert!(!slots.stopped_endpoint(2, 3));
    assert!(!slots.stopped_endpoint(3, 1));
    slots.reset_confirmed();
    assert!(!slots.live(one) && !slots.live(two));
    assert_ne!(slots.claim(1), Some(one));
}

#[test]
fn secondary_input_fences_once_before_endpoint_stop_and_keeps_keyboard_live() {
    let mut table = Table::new(4);
    let keyboard = table.claim(1).unwrap();
    let mouse = table.claim(2).unwrap();
    assert!(table.enable_endpoint(keyboard, 3));
    assert!(table.enable_endpoint(mouse, 1));
    assert!(table.enable_endpoint(mouse, 3));
    assert!(table.bind(keyboard, Class::Keyboard, Some(Consumer::Keyboard)));
    assert!(table.bind(mouse, Class::Mouse, Some(Consumer::Pointer)));
    let mut loss = None;
    assert!(table.fence_consumer(mouse, |handle, consumer| loss = Some((handle, consumer))));
    assert_eq!(loss, Some((mouse, Consumer::Pointer)));
    assert!(table.fence_consumer(mouse, |_, _| panic!("duplicate loss")));
    assert_eq!(table.route(2, 3), Some(mouse));
    assert_eq!(table.route(1, 3), Some(keyboard));
    let mut retirement = table.retirement(mouse).unwrap();
    for expected in [Command::Stop(1), Command::Stop(3), Command::Disable] {
        assert_eq!(retirement.command(), Some(expected));
        assert!(!table.finish(&retirement, |_| panic!("DMA still owned")));
        retirement.confirm();
    }
    assert!(table.finish(&retirement, |_| {}));
    assert!(!table.live(mouse));
    assert_ne!(table.claim(2), Some(mouse));
    assert_eq!(table.route(1, 3), Some(keyboard));
    table.fail(|handle, consumer| assert_eq!((handle, consumer), (keyboard, Consumer::Keyboard)));
}

fn keyboard_and_mouse(table: &mut Table) -> (Handle, Handle) {
    let keyboard = table.claim(1).unwrap();
    let mouse = table.claim(2).unwrap();
    assert!(table.enable_endpoint(keyboard, 3));
    assert!(table.enable_endpoint(mouse, 1));
    assert!(table.enable_endpoint(mouse, 3));
    assert!(table.bind(keyboard, Class::Keyboard, Some(Consumer::Keyboard)));
    assert!(table.bind(mouse, Class::Mouse, Some(Consumer::Pointer)));
    (keyboard, mouse)
}

#[test]
fn matched_mouse_failure_retires_only_the_mouse_slot_and_keyboard_stays_live() {
    let mut table = Table::new(4);
    let (keyboard, mouse) = keyboard_and_mouse(&mut table);
    assert_eq!(
        table.transfer_fault(2, 3, mouse, 3),
        FaultScope::Slot(mouse)
    );
    let mut closed = Vec::new();
    assert!(table.fence_consumer(mouse, |handle, consumer| closed.push((handle, consumer))));
    // A further failure while the retirement runs stays slot-local.
    assert_eq!(
        table.transfer_fault(2, 3, mouse, 3),
        FaultScope::Slot(mouse)
    );
    let mut retirement = table.retirement(mouse).unwrap();
    for expected in [Command::Stop(1), Command::Stop(3), Command::Disable] {
        assert_eq!(retirement.command(), Some(expected));
        assert!(!table.finish(&retirement, |_| panic!("mouse DMA unsettled")));
        retirement.confirm();
    }
    let mut effects = Vec::new();
    assert!(table.finish(&retirement, |effect| effects.push(effect)));
    assert_eq!(effects, [Effect::ClearDcbaa(2), Effect::ZeroPages(2)]);
    assert_eq!(closed, [(mouse, Consumer::Pointer)]);
    assert!(!table.quarantined());
    assert!(table.live(keyboard));
    assert_eq!(table.route(1, 3), Some(keyboard));
    // An event after the release is no longer the mouse's.
    assert_eq!(table.transfer_fault(2, 3, mouse, 3), FaultScope::Controller);
}

#[test]
fn unmatched_stale_or_keyboard_transfer_faults_stay_controller_wide() {
    let mut table = Table::new(4);
    let (keyboard, mouse) = keyboard_and_mouse(&mut table);
    for (id, endpoint) in [(2, 1), (1, 3), (3, 3), (0, 3), (2, 0), (2, 32), (5, 3)] {
        assert_eq!(
            table.transfer_fault(id, endpoint, mouse, 3),
            FaultScope::Controller,
            "slot {id} endpoint {endpoint}"
        );
    }
    assert_eq!(
        table.transfer_fault(1, 3, keyboard, 3),
        FaultScope::Controller
    );
    // A retired and reclaimed slot ID belongs to a new generation.
    let mut retirement = table.retirement(mouse).unwrap();
    while retirement.command().is_some() {
        retirement.confirm();
    }
    assert!(table.finish(&retirement, |_| {}));
    let fresh = table.claim(2).unwrap();
    assert!(table.enable_endpoint(fresh, 3));
    assert!(table.bind(fresh, Class::Mouse, Some(Consumer::Pointer)));
    assert_eq!(table.transfer_fault(2, 3, mouse, 3), FaultScope::Controller);
    assert_eq!(
        table.transfer_fault(2, 3, fresh, 3),
        FaultScope::Slot(fresh)
    );
    table.quarantine(|_, _| {});
    assert_eq!(table.transfer_fault(2, 3, fresh, 3), FaultScope::Controller);
}

#[test]
fn halted_mouse_endpoint_is_reset_not_stopped_before_disable_slot() {
    let mut table = Table::new(4);
    let (keyboard, mouse) = keyboard_and_mouse(&mut table);
    let mut retirement = table.retirement(mouse).unwrap();
    assert!(retirement.endpoint_halted(3));
    assert!(!retirement.endpoint_halted(5), "endpoint never enabled");
    let mut seen = Vec::new();
    while let Some(command) = retirement.command() {
        seen.push(command);
        assert!(!table.finish(&retirement, |_| panic!("mouse DMA unsettled")));
        retirement.confirm();
    }
    assert_eq!(
        seen,
        [Command::Stop(1), Command::Reset(3), Command::Disable]
    );
    assert!(table.finish(&retirement, |_| {}));
    assert!(!table.quarantined());
    assert_eq!(table.route(1, 3), Some(keyboard));
}

#[test]
fn halt_during_retirement_converts_only_an_unissued_stop() {
    let mut table = Table::new(4);
    let (_, mouse) = keyboard_and_mouse(&mut table);
    let mut retirement = table.retirement(mouse).unwrap();
    // Stop(1) is in flight; the halt names the interrupt endpoint.
    assert_eq!(retirement.command(), Some(Command::Stop(1)));
    assert!(retirement.endpoint_halted(3));
    assert_eq!(retirement.command(), Some(Command::Stop(1)));
    retirement.confirm();
    assert_eq!(retirement.command(), Some(Command::Reset(3)));
    retirement.confirm();
    // Once confirmed, a later halt cannot rewrite the plan.
    assert!(!retirement.endpoint_halted(3));
    assert_eq!(retirement.command(), Some(Command::Disable));
    // A stream-stopped endpoint needs neither receipt.
    let mut other = table.retirement(mouse).unwrap();
    assert!(other.endpoint_halted(3));
    other.endpoint_already_stopped(3);
    assert_eq!(other.command(), Some(Command::Stop(1)));
    other.confirm();
    assert_eq!(other.command(), Some(Command::Disable));
}

const TD: u64 = 0x1010;

fn stop_mouse_without_transfer_event(table: &mut Table, mouse: Handle) -> Retirement {
    let mut retirement = table.retirement(mouse).unwrap();
    retirement.endpoint_already_stopped(1);
    assert_eq!(retirement.command(), Some(Command::Stop(3)));
    assert!(table.retire_transfer(mouse, 3, TD));
    retirement.confirm();
    assert_eq!(retirement.command(), Some(Command::Disable));
    retirement.confirm();
    retirement
}

#[test]
fn absent_transfer_event_does_not_block_matched_mouse_stop_and_disable() {
    let mut table = Table::new(4);
    let (keyboard, mouse) = keyboard_and_mouse(&mut table);
    let retirement = stop_mouse_without_transfer_event(&mut table, mouse);
    assert_eq!(table.take_stale_transfer(2, 3, TD, 26), Some(mouse));
    assert!(table.finish(&retirement, |_| {}));
    assert!(table.live(keyboard));
    assert!(!table.live(mouse));
    assert_eq!(table.take_stale_transfer(2, 3, TD, 26), None);
}

fn transfer(code: u8) -> crate::xhci_ring::Event {
    crate::xhci_ring::Event::Transfer {
        trb: TD,
        code,
        residual: 0,
        slot: 2,
        endpoint: 3,
        event_data: false,
    }
}

#[test]
fn stopped_event_is_accepted_before_or_after_the_command_receipt() {
    for code in 26..=28 {
        assert_eq!(
            crate::usb_keyboard::mouse_outcome(transfer(code), Some(TD), 2, 3, 4, true),
            crate::usb_keyboard::MouseOutcome::Completed(None)
        );
        let mut table = Table::new(4);
        let (_, mouse) = keyboard_and_mouse(&mut table);
        let retirement = stop_mouse_without_transfer_event(&mut table, mouse);
        assert_eq!(table.take_stale_transfer(2, 3, TD, code), Some(mouse));
        assert!(table.finish(&retirement, |_| {}));
        assert_eq!(table.take_stale_transfer(2, 3, TD, code), None);
    }
}

#[test]
fn allowed_stopped_codes_are_stale_but_an_unexpected_code_quarantines() {
    let mut table = Table::new(4);
    let (keyboard, mouse) = keyboard_and_mouse(&mut table);
    let retirement = stop_mouse_without_transfer_event(&mut table, mouse);
    for code in [1, 13, 26, 27, 28] {
        assert_eq!(table.take_stale_transfer(2, 3, TD, code), Some(mouse));
        assert!(table.retire_transfer(mouse, 3, TD));
    }
    for code in [2, 3, 4, 5, 6, 25, 29] {
        assert_eq!(table.take_stale_transfer(2, 3, TD, code), None);
    }
    assert!(table.finish(&retirement, |_| {}));
    assert!(table.live(keyboard));
    assert_eq!(table.take_stale_transfer(2, 3, 0x2020, 26), None);
}

#[test]
fn successor_same_trb_event_is_routed_not_consumed_as_stale() {
    let mut table = Table::new(4);
    let (_, mouse) = keyboard_and_mouse(&mut table);
    let retirement = stop_mouse_without_transfer_event(&mut table, mouse);
    assert!(table.finish(&retirement, |_| {}));
    let successor = table.claim(2).unwrap();
    assert!(table.enable_endpoint(successor, 1));
    assert!(table.enable_endpoint(successor, 3));
    assert!(table.bind(successor, Class::Mouse, Some(Consumer::Pointer)));
    assert_ne!(successor, mouse);
    assert_eq!(table.take_stale_transfer(2, 3, TD, 1), None);
    let routed = table.route(2, 3).unwrap();
    assert_eq!(routed, successor);
    assert_eq!(
        crate::usb_keyboard::mouse_outcome(transfer(1), Some(TD), routed.id(), 3, 4, false),
        crate::usb_keyboard::MouseOutcome::Completed(Some(4))
    );
    assert!(table.live(successor));
}

#[test]
fn routed_mouse_ambiguity_quarantines_only_that_slot_without_dma_reuse() {
    let mut table = Table::new(4);
    let (keyboard, mouse) = keyboard_and_mouse(&mut table);
    assert!(table.retire_transfer(mouse, 3, TD));
    assert_eq!(table.take_stale_transfer(2, 3, 0x2020, 26), None);
    let mut closed = Vec::new();
    assert!(table.quarantine_slot(mouse, |handle, consumer| closed.push((handle, consumer))));
    assert_eq!(closed, [(mouse, Consumer::Pointer)]);
    assert!(!table.quarantined());
    assert!(!table.live(mouse));
    assert!(table.live(keyboard));
    assert_eq!(table.route(1, 3), Some(keyboard));
    assert_eq!(table.route(2, 3), None);
    assert!(table.claim(2).is_none());
    let retirement = table.retirement(mouse);
    assert!(retirement.is_none());
    assert!(!table.quarantine_slot(mouse, |_, _| panic!("duplicate slot quarantine")));
    table.quarantine(|_, _| {});
    assert!(!table.live(keyboard));
}

#[test]
fn command_ring_failures_stay_controller_wide_even_for_stopped_mouse_endpoint() {
    let mut table = Table::new(4);
    let (_, mouse) = keyboard_and_mouse(&mut table);
    for code in [24, 25] {
        for (stopped, halted) in [(None, None), (Some(3), None), (None, Some(3))] {
            assert_eq!(
                table.command_fault(mouse, Command::Stop(3), code, stopped, halted),
                FaultScope::Controller,
                "code {code}, stopped {stopped:?}, halted {halted:?}"
            );
        }
    }
}

#[test]
fn only_observed_stopped_or_halted_stop_context_error_is_slot_local() {
    let mut table = Table::new(4);
    let (keyboard, mouse) = keyboard_and_mouse(&mut table);
    for (stopped, halted) in [(Some(3), None), (None, Some(3))] {
        assert_eq!(
            table.command_fault(mouse, Command::Stop(3), 19, stopped, halted),
            FaultScope::Slot(mouse)
        );
    }
    for (stopped, halted) in [(None, None), (Some(1), None), (None, Some(1))] {
        assert_eq!(
            table.command_fault(mouse, Command::Stop(3), 19, stopped, halted),
            FaultScope::Controller
        );
    }
    for command in [Command::Reset(3), Command::Disable] {
        assert_eq!(
            table.command_fault(mouse, command, 19, Some(3), Some(3)),
            FaultScope::Controller
        );
    }
    assert_eq!(
        table.command_fault(keyboard, Command::Stop(3), 19, Some(3), None),
        FaultScope::Controller
    );
    assert_eq!(
        table.command_fault(mouse, Command::Stop(5), 19, Some(5), None),
        FaultScope::Controller
    );
    let mut retirement = table.retirement(mouse).unwrap();
    while retirement.command().is_some() {
        retirement.confirm();
    }
    assert!(table.finish(&retirement, |_| {}));
    assert_eq!(
        table.command_fault(mouse, Command::Stop(3), 19, Some(3), None),
        FaultScope::Controller
    );
}

#[test]
fn other_completion_codes_stay_controller_wide_with_a_matching_halt() {
    let mut table = Table::new(4);
    let (_, mouse) = keyboard_and_mouse(&mut table);
    // Includes TRB Error (5). An endpoint observation cannot make it local.
    for code in (u8::MIN..=u8::MAX).filter(|&code| code != 19) {
        assert_eq!(
            table.command_fault(mouse, Command::Stop(3), code, None, Some(3)),
            FaultScope::Controller,
            "code {code}"
        );
    }
}

#[test]
fn halt_while_stop_is_pending_preserves_the_issued_command() {
    let mut table = Table::new(4);
    let (keyboard, mouse) = keyboard_and_mouse(&mut table);
    let mut plan = table.retirement(mouse).unwrap();
    plan.endpoint_already_stopped(1);
    let pending = plan.command().unwrap();
    assert_eq!(pending, Command::Stop(3));
    assert!(plan.observe_halt_during_command(3));
    assert_eq!(plan.command(), Some(pending));
    assert_eq!(
        table.command_fault(mouse, pending, 19, None, Some(3)),
        FaultScope::Slot(mouse)
    );
    assert!(table.quarantine_slot(mouse, |_, _| {}));
    assert!(!table.finish(&plan, |_| panic!("failed Stop cleared slot storage")));
    assert!(table.claim(mouse.id()).is_none());
    assert_eq!(table.route(keyboard.id(), 3), Some(keyboard));
}
