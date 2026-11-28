// The ordinary runtime shares one absolute budget across a missing reply.
include!("fixtures/runtime_reply_host.rs");
#[test]
fn explicit_deadline_fences_before_another_request() {
    IO.lock().unwrap().server = Some(fixture(b"deadline fixture"));
    runtime_fsd::install(&[(REQUEST, REPLY)]);
    runtime_fsd::check_server(0, false).unwrap();
    IO.lock().unwrap().withhold = true;
    let before = ticks();
    let frame = || Frame::request(op::OPEN).u32(1).bytes(FILE).finish();
    assert_eq!(runtime_fsd::request_on_within(0, frame(), 5), Err(-110));
    assert_eq!(ticks() - before, 5);
    assert_eq!(runtime_fsd::request_on_within(0, frame(), 5), Err(-116));
    assert_eq!(IO.lock().unwrap().operations, [op::VERSION, op::OPEN]);
    assert_eq!(ticks() - before, 5);
}
