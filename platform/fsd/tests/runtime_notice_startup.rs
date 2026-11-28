// The real legacy FSD conversation and control dispatcher, with only timed
// transfer and ticks substituted. A completed reply can be observed late.
include!("fixtures/runtime_reply_host.rs");

#[test]
fn a_delayed_startup_notice_fences_healthy_following_file_reads() {
    {
        let mut io = IO.lock().unwrap();
        io.service_channel = 0;
        io.server = Some(fixture_with_control_mounts(
            b"valid startup file",
            vec![Mount::new(b"/home/operator", true)],
        ));
    }
    runtime_fsd::install(&[(REQUEST, REPLY)]);
    runtime_fsd::check_server(0, false).unwrap();
    let notice = || Frame::request(op::NOTICE).bytes(b"host public key").finish();

    IO.lock().unwrap().complete_reply_delay = 225;
    assert_eq!(runtime_fsd::request_on_within(0, notice(), 100), Err(-110));
    assert_eq!(runtime_fsd::open(FILE, 1), -116);
    {
        let io = IO.lock().unwrap();
        assert_eq!(io.operations, [op::VERSION, op::NOTICE]);
        assert!(!io.server.as_ref().unwrap().fs.poisoned());
    }

    assert_eq!(runtime_fsd::reconcile_own_channel(100), Ok((0, Vec::new())));
    IO.lock().unwrap().complete_reply_delay = 225;
    assert_eq!(runtime_fsd::request_on(0, notice()), Ok((0, Vec::new())));
    assert!(runtime_fsd::open(FILE, 1) > 0);
    assert_eq!(
        IO.lock().unwrap().operations,
        [op::VERSION, op::NOTICE, op::NOTICE, op::OPEN]
    );
}
