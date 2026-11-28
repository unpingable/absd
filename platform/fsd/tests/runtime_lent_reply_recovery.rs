// Ordinary borrower-return consumer, with a real FSD file/reply.
include!("fixtures/runtime_reply_host.rs");
#[test]
fn ordinary_open_refuses_boundedly_after_child_stops_mid_file_reply() {
    let mut file = vec![b'x'; 512];
    file[232..236].copy_from_slice(&proto::MAGIC);
    file[236..240].copy_from_slice(&65536u32.to_le_bytes());
    file[240..248].copy_from_slice(&123u64.to_le_bytes());
    IO.lock().unwrap().server = Some(fixture(&file));
    runtime_fsd::install(&[(REQUEST, REPLY)]);
    runtime_fsd::check_server(0, false).unwrap();
    let plan = runtime_fsd::plan_child().unwrap();
    assert!(matches!(plan, runtime_fsd::Plan::Lend((REQUEST, REPLY))));
    runtime_fsd::child_started(&plan, 41);
    // The file contains a plausible header at the first byte left unread.
    // Build its actual READ_AT reply, then interrupt after 256 wire bytes.
    let reply = {
        let mut io = IO.lock().unwrap();
        let server = io.server.as_mut().unwrap();
        let opened = serve(
            server,
            &Frame::request(op::OPEN).u32(1).bytes(FILE).finish(),
            0x500000000,
        );
        let handle = proto::Reader(&opened[proto::HEADER..]).i64().unwrap();
        assert_eq!(handle, 1);
        let reply = serve(
            server,
            &Frame::request(op::READ_AT)
                .u64(handle as u64)
                .u64(0)
                .u32(512)
                .finish(),
            0x500000001,
        );
        assert_eq!(proto::Reader(&reply[proto::HEADER..]).i64(), Some(512));
        reply
    };
    assert_eq!(&reply[256..260], &proto::MAGIC);
    IO.lock().unwrap().reply.extend(&reply[256..]);
    // Separate process tests cover the successful owned-wait notification.
    runtime_fsd::child_reaped(41);
    let before = ticks();
    assert_eq!(runtime_fsd::open(FILE, 1), -110);
    assert_eq!(ticks() - before, 5000, "ordinary call keeps one absolute bound");
    let operations = IO.lock().unwrap().operations.clone();
    assert_eq!(operations, [op::VERSION, op::OPEN]);
    assert_eq!(runtime_fsd::open(FILE, 1), -116);
    assert_eq!(runtime_fsd::request_on_within(0, Frame::request(op::OPEN).u32(1).bytes(FILE).finish(), 5), Err(-116));
    assert_eq!(IO.lock().unwrap().operations, operations, "fenced channel sends no further requests");
    assert_eq!(ticks() - before, 5000, "refusal does not restart the deadline");
}
