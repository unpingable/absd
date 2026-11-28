// An ordinary live READ_AT must retain its outer frame across transport quiet.
include!("fixtures/runtime_reply_host.rs");
#[test]
fn live_file_reply_keeps_outer_frame_during_a_quiet_interval() {
    let mut file = vec![b'x'; 512];
    // Initial VERSION is sequence1, OPEN sequence2, READ_AT sequence3.
    // These are file bytes, delivered inside a valid outer READ_AT reply.
    let inner = Frame::reply(0).finish_seq((7u64 << 32) | 3);
    file[..inner.len()].copy_from_slice(&inner);
    IO.lock().unwrap().server = Some(fixture(&file));
    runtime_fsd::install(&[(REQUEST, REPLY)]);
    runtime_fsd::check_server(0, false).unwrap();
    let handle = runtime_fsd::open(FILE, 1);
    assert_eq!(handle, 1);
    IO.lock().unwrap().pause_next_read_reply = true;
    let mut observed = [0u8; 512];
    assert_eq!(runtime_fsd::read_at(handle as u64, 0, &mut observed), 512);
    assert_eq!(&observed, file.as_slice());
}
