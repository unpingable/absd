use super::*;

const RING: u64 = 0x2000;

fn event(index: usize, code: u8, residual: u32) -> Event {
    Event::Transfer {
        slot: 3,
        endpoint: 2,
        trb: RING + index as u64 * TRB_BYTES,
        code,
        residual,
        event_data: false,
    }
}

fn feed(ring: &mut Queue, count: usize) {
    for i in 0..count {
        ring.push(i % IOC_EVERY == IOC_EVERY - 1 || i == count - 1)
            .unwrap();
    }
}

#[test]
fn queue_holds_64_packets_and_reuses_only_confirmed_prefix() {
    let mut queue = Queue::new();
    feed(&mut queue, 64);
    assert!(queue.push(true).is_none());
    assert_eq!(
        queue.complete(event(15, SUCCESS, 0), RING, 3, 2, false),
        Err(Error::Identity)
    );
    assert_eq!(queue.room(), 0);
    assert_eq!(
        queue.complete(event(7, SUCCESS, 0), RING, 3, 2, false),
        Ok(Completion::Delivered(8))
    );
    for index in 0..8 {
        let position = queue.push(index == 7).unwrap();
        assert_eq!(position.index, index);
        assert!(!position.cycle);
    }
    assert_eq!(queue.room(), 0);
}

#[test]
fn missed_service_counts_only_a_matching_td_and_restarts_after_draining() {
    let mut queue = Queue::new();
    feed(&mut queue, 16);
    assert_eq!(
        queue.complete(event(2, MISSED_SERVICE, 192), RING, 3, 2, false),
        Ok(Completion::Missed(3))
    );
    assert_eq!(queue.room(), 0);
    assert_eq!(
        queue.complete(event(7, SUCCESS, 0), RING, 3, 2, false),
        Ok(Completion::Delivered(5))
    );
    assert_eq!(
        queue.complete(event(15, SUCCESS, 0), RING, 3, 2, false),
        Ok(Completion::Delivered(8))
    );
    assert_eq!(queue.room(), 64);
    assert!(queue.take_restart());
}

#[test]
fn underrun_does_not_free_pending_payload_or_accept_foreign_pointer() {
    let mut queue = Queue::new();
    feed(&mut queue, 8);
    assert_eq!(
        queue.complete(event(65, RING_UNDERRUN, 0), RING, 3, 2, false),
        Err(Error::Identity)
    );
    assert_eq!(
        queue.complete(event(8, RING_UNDERRUN, 0), RING, 3, 2, false),
        Ok(Completion::Underrun)
    );
    assert_eq!(queue.room(), 0);
    assert_eq!(
        queue.complete(event(7, SUCCESS, 0), RING, 3, 2, false),
        Ok(Completion::Delivered(8))
    );
    assert!(queue.take_restart());
}

#[test]
fn stopped_and_faulted_tds_keep_payload_until_slot_retirement() {
    let mut queue = Queue::new();
    feed(&mut queue, 8);
    assert_eq!(
        queue.complete(event(1, 6, 192), RING, 3, 2, false),
        Err(Error::Endpoint)
    );
    assert_eq!(
        queue.complete(event(2, 26, 0), RING, 3, 2, true),
        Ok(Completion::Stopped)
    );
    assert_eq!(queue.pending(), 8);
    assert_eq!(
        queue.complete(event(64, 26, 0), RING, 3, 2, true),
        Ok(Completion::Stopped)
    );
    assert_eq!(queue.pending(), 8);
    assert_eq!(
        queue.complete(event(65, 26, 0), RING, 3, 2, true),
        Err(Error::Identity)
    );
}

#[test]
fn explicit_frames_respect_ist_and_wrap_and_legacy_uses_sia() {
    assert_eq!(threshold(0x0f), 56);
    assert_eq!(threshold(7), 7);
    let mut schedule = Schedule::new(true, 0x0f);
    assert_eq!(schedule.next(0x3ffb), Some(Start::Asap));
    assert_eq!(schedule.next(0x3ffb), Some(Start::Frame(8)));
    assert_eq!(schedule.next(0x3ffc), Some(Start::Frame(9)));
    assert_eq!(schedule.next(0x004f), None);
    schedule.restart();
    assert_eq!(schedule.next(0x0050), Some(Start::Asap));
    let mut legacy = Schedule::new(false, 0x0f);
    assert_eq!(legacy.next(34), Some(Start::Asap));
    assert_eq!(legacy.next(35), Some(Start::Asap));
}

#[test]
fn full_speed_out_context_and_trb_have_exact_shape() {
    assert!(Endpoint::new(0x81, 192).is_none());
    assert!(Endpoint::new(2, 191).is_none());
    assert!(Endpoint::new(0x11, 192).is_none());
    assert!(Endpoint::new(1, 1024).is_none());
    let ep = Endpoint::new(1, 192).unwrap();
    assert_eq!(ep.dci(), 2);
    assert_eq!(
        ep.context(RING),
        [
            3 << 16,
            (192 << 16) | (1 << 3),
            0x2001,
            0,
            (192 << 16) | 192
        ]
    );
    assert_eq!(
        trb(0x3000, Start::Frame(23), true, true),
        [0x3000, 0, 192, (5 << 10) | (23 << 20) | (1 << 5) | 1]
    );
    assert_eq!(
        trb(0x3000, Start::Asap, false, false)[3],
        (1 << 31) | (5 << 10)
    );
}

#[test]
fn stop_of_a_drained_ring_confirms_only_while_retiring() {
    let null = |code| Event::Transfer {
        slot: 3,
        endpoint: 2,
        trb: 0,
        code,
        residual: 0,
        event_data: false,
    };
    let mut queue = Queue::new();
    feed(&mut queue, 8);
    assert_eq!(
        queue.complete(event(7, SUCCESS, 0), RING, 3, 2, false),
        Ok(Completion::Delivered(8))
    );
    assert_eq!(
        queue.complete(event(8, RING_UNDERRUN, 0), RING, 3, 2, false),
        Ok(Completion::Underrun)
    );
    assert_eq!(queue.pending(), 0);
    // Running or Idle: nothing was stopped, so a stop indication is foreign.
    for code in [26, 27] {
        assert_eq!(
            queue.complete(event(8, code, 0), RING, 3, 2, false),
            Err(Error::Identity)
        );
    }
    // Settling after the Stop Endpoint this transport issued: the event may
    // name the dequeue TRB, the Link TRB or nothing.
    for trb in [event(8, 26, 0), event(64, 27, 0), null(26), null(28)] {
        assert_eq!(
            queue.complete(trb, RING, 3, 2, true),
            Ok(Completion::Stopped)
        );
        assert_eq!(queue.pending(), 0);
    }
    // Other codes and foreign pointers stay errors.
    assert_eq!(
        queue.complete(event(8, 4, 0), RING, 3, 2, true),
        Err(Error::Identity)
    );
    assert_eq!(
        queue.complete(event(65, 26, 0), RING, 3, 2, true),
        Err(Error::Identity)
    );
    assert_eq!(
        queue.complete(event(8, 26, 0), RING, 4, 2, true),
        Err(Error::Identity)
    );
}

#[test]
fn null_missed_service_lets_the_next_completion_cover_skipped_tds() {
    let null = Event::Transfer {
        slot: 3,
        endpoint: 2,
        trb: 0,
        code: MISSED_SERVICE,
        residual: 0,
        event_data: false,
    };
    let mut queue = Queue::new();
    feed(&mut queue, 16);
    assert_eq!(
        queue.complete(null, RING, 3, 2, false),
        Ok(Completion::Skipped)
    );
    assert_eq!(queue.pending(), 16);
    // The controller skipped the IOC TD at 7; the event for 15 covers both.
    assert_eq!(
        queue.complete(event(15, SUCCESS, 0), RING, 3, 2, false),
        Ok(Completion::Delivered(16))
    );
    assert_eq!(queue.pending(), 0);
    // Without a preceding miss, skipping an IOC TD is still an identity error.
    feed(&mut queue, 16);
    assert_eq!(
        queue.complete(event(15, SUCCESS, 0), RING, 3, 2, false),
        Err(Error::Identity)
    );
    // While retiring, a null miss releases nothing.
    assert_eq!(
        queue.complete(null, RING, 3, 2, true),
        Ok(Completion::Stopped)
    );
    assert_eq!(queue.pending(), 16);
}

#[test]
fn retiring_does_not_launder_a_malformed_success_event() {
    let mut queue = Queue::new();
    feed(&mut queue, 8);
    // No IOC was posted on this TD. Slot, DCI and TRB address alone
    // cannot turn a success for it into a valid completion.
    assert_eq!(
        queue.complete(event(0, SUCCESS, 0), RING, 3, 2, true),
        Err(Error::Endpoint)
    );
    assert_eq!(queue.pending(), 8);
}
