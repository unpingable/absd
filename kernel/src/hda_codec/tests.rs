use super::*;

#[test]
fn graph_walk_handles_cycles_and_selects_the_connected_analog_dac() {
    let mut graph = Graph::new();
    graph.nodes[3] = Widget {
        caps: (4 << 20) | 1,
        pin: 0x1c,
        config: 0x02211040,
        connections: Connections::new(),
        ..Widget::EMPTY
    };
    graph.nodes[3].connections.push(5, false).unwrap();
    graph.nodes[5].caps = (3 << 20) | 1;
    graph.nodes[5].connections.push(3, false).unwrap();
    graph.nodes[5].connections.push(7, false).unwrap();
    graph.nodes[5].connections.push(9, false).unwrap();
    graph.nodes[7].caps = (1 << 9) | 1;
    graph.nodes[7].pcm = true;
    graph.nodes[9].caps = 1;
    graph.nodes[9].pcm = true;
    let route = graph.routes()[0].unwrap();
    assert_eq!(route.pin(), 3);
    assert_eq!(route.dac(), 9);
    assert_eq!(route.steps(), &[(3, 0), (5, 2), (9, 0)]);
}

#[test]
fn packed_ranges_preserve_expanded_selector_index_and_reject_bad_ranges() {
    let mut connections = Connections::new();
    connections.push(0x10, false).unwrap();
    connections.push(0x13, true).unwrap();
    assert_eq!(connections.nodes(), &[0x10, 0x11, 0x12, 0x13]);
    assert!(connections.push(0x13, true).is_err());
    assert!(connections.push(0x80, false).is_err());
    assert!(Connections::new().push(1, true).is_err());
}

#[test]
fn disconnected_eapd_pin_is_never_guessed_to_be_a_speaker() {
    let mut graph = Graph::new();
    graph.nodes[0x18] = Widget {
        caps: (4 << 20) | 1,
        pin: 0x10014,
        config: 0x40f001f0,
        ..Widget::EMPTY
    };
    graph.nodes[0x18].connections.push(0x10, false).unwrap();
    graph.nodes[0x10].caps = 1;
    graph.nodes[0x10].pcm = true;
    assert_eq!(graph.routes(), [None, None]);
    graph.nodes[0x18].config = 0x90170110;
    let speaker = graph.routes()[1].unwrap();
    assert_eq!(speaker.pin(), 0x18);
    assert_eq!(speaker.dac(), 0x10);
}

#[test]
fn playback_reserves_whole_submissions_across_wrap_and_keeps_a_dma_guard() {
    let mut ring = Ring::new();
    assert_eq!(ring.reserve(1920), Ok(0));
    ring.running = true;
    assert_eq!(ring.observe(1024, false), progress(0, 1024, false));
    assert_eq!(ring.reserve(1920), Ok(1024 + LEAD_BYTES));
    assert_eq!(ring.reserve(1), Err(RingError::Invalid));
    assert_eq!(ring.reserve(1924), Err(RingError::Invalid));
    assert_eq!(ring.observe(0, false), Err(RingError::Position));
    assert_eq!(ring.observe(8192, false), progress(1024, 7168, true));
    let near_end = RING_BYTES - 768;
    for position in [RING_BYTES / 4, RING_BYTES / 2, near_end] {
        ring.observe(position, false).unwrap();
    }
    assert_eq!(ring.reserve(1920), Ok(LEAD_BYTES - 768));
    assert_eq!(ring.observe(1024, false), progress(near_end, 1792, false));
    while ring.reserve(1920).is_ok() {}
    let before = ring.written;
    assert_eq!(ring.reserve(1920), Err(RingError::Full));
    assert_eq!(ring.written, before);
}

fn progress(from: usize, bytes: usize, underrun: bool) -> Result<Observation, RingError> {
    Ok(Observation::Progress {
        from,
        bytes,
        underrun,
    })
}

#[test]
fn hda_late_refill_counts_one_underrun_and_accepts_more_pcm() {
    let mut ring = Ring::new();
    assert_eq!(ring.reserve(1920), Ok(0));
    ring.running = true;
    let late_cursor = 53 * 192;
    assert_eq!(
        ring.observe(late_cursor, false),
        progress(0, late_cursor, true)
    );
    assert_eq!(
        ring.observe(late_cursor + 192, false),
        progress(late_cursor, 192, false)
    );
    let cursor = late_cursor + 192;
    assert_eq!(ring.reserve(1920), Ok(cursor + LEAD_BYTES));
    assert_eq!(
        ring.observe(cursor + LEAD_BYTES + 1924, false),
        progress(cursor, LEAD_BYTES + 1924, true)
    );
}

#[test]
fn hda_ambiguous_cursor_resyncs_but_invalid_positions_still_fail() {
    let mut ring = Ring::new();
    assert_eq!(ring.reserve(1920), Ok(0));
    ring.running = true;
    assert_eq!(ring.observe(1024, false), progress(0, 1024, false));
    assert_eq!(ring.observe(1020, false), Err(RingError::Position));
    assert_eq!(ring.observe(RING_BYTES, true), Err(RingError::Position));
    assert_eq!(ring.observe(1023, true), Err(RingError::Position));
    assert_eq!(ring.observe(1024, true), Ok(Observation::Resync));
    assert_eq!(ring.written, 896);
    assert!(ring.restart_on_silence());
    assert_eq!(ring.observe(192, false), progress(0, 192, false));
    assert!(!ring.restart_on_silence());
    assert_eq!(ring.reserve(1920), Ok(LEAD_BYTES));
}

#[test]
fn hda_ring_holds_two_hundred_ms_with_dma_guards() {
    const BYTES_IN_200_MS: usize = 48_000 * 4 / 5;
    let mut ring = Ring::new();
    ring.running = true;
    for period in 0..BYTES_IN_200_MS / crate::sound_protocol::PERIOD_BYTES {
        assert_eq!(
            ring.reserve(crate::sound_protocol::PERIOD_BYTES),
            Ok(LEAD_BYTES + period * crate::sound_protocol::PERIOD_BYTES)
        );
    }
}
