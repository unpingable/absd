include!("fixtures/runtime_reply_host.rs");

static TEST: Mutex<()> = Mutex::new(());

#[test]
fn complete_reply_arriving_after_the_deadline_is_refused() {
    let _guard = TEST.lock().unwrap();
    IO.lock().unwrap().server = Some(fixture(b"deadline fixture"));
    runtime_fsd::install(&[(REQUEST, REPLY)]);
    runtime_fsd::check_server(0, false).unwrap();
    IO.lock().unwrap().complete_reply_delay = 6;
    let before = ticks();
    let frame = Frame::request(op::OPEN).u32(1).bytes(FILE).finish();
    assert_eq!(runtime_fsd::request_on_within(0, frame, 5), Err(-110));
    assert_eq!(ticks() - before, 6);
}

#[test]
fn setup_and_request_share_the_original_absolute_deadline() {
    let _guard = TEST.lock().unwrap();
    {
        let mut io = IO.lock().unwrap();
        io.server = Some(fixture(b"deadline fixture"));
        io.reply.clear();
        io.operations.clear();
        io.late.clear();
        io.withhold = false;
        io.paused = false;
        io.pause_next_read_reply = false;
        io.complete_reply_delay = 0;
    }
    runtime_fsd::install(&[(REQUEST, REPLY)]);
    let deadline = ticks() + 5;
    IO.lock().unwrap().complete_reply_delay = 4;
    runtime_fsd::check_server_before(0, false, deadline).unwrap();
    IO.lock().unwrap().complete_reply_delay = 4;
    let frame = Frame::request(op::OPEN).u32(1).bytes(FILE).finish();
    assert_eq!(
        runtime_fsd::request_on_before(0, frame, deadline),
        Err(-110)
    );
    assert_eq!(IO.lock().unwrap().operations, [op::VERSION, op::OPEN]);
    assert!(ticks() >= deadline);
}
