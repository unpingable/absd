// Exercise the server and runtime through the same startup exchange as sshd.
include!("fixtures/runtime_reply_host.rs");

#[test]
fn enrollment_control_listing_does_not_expand_binding_requests() {
    let mut mounts = vec![
        Mount::new(b"/ssh", false),
        Mount::new(b"/bin", false),
        Mount::new(b"/etc", false),
        Mount::new(absd_fsd::log::DIR, true),
        Mount::new(absd_fsd::journal::DIR, false),
        Mount::new(b"/var/log/journal-health", false),
        Mount::new(absd_fsd::recovery::DIR, false),
        Mount::new(absd_fsd::recovery::FACTS, true),
    ];
    runtime_fsd::install(&[(REQUEST, REPLY)]);
    for extra in [
        None,
        Some(absd_fsd::write_guard::LOCAL_PATH),
        Some(b"/more1"),
        Some(b"/more2"),
        Some(b"/more3"),
        Some(b"/more4"),
        Some(b"/more5"),
    ] {
        if let Some(path) = extra {
            mounts.push(Mount::new(path, true));
        }
        {
            let mut io = IO.lock().unwrap();
            io.service_channel = 0;
            io.server = Some(fixture_with_control_mounts(b"", mounts.clone()));
        }
        runtime_fsd::check_server(0, false).unwrap();
        if mounts.len() <= 12 {
            assert_eq!(runtime_fsd::mounts(), Ok(mounts.clone()));
        } else {
            assert_eq!(runtime_fsd::mounts(), Err(proto::status::IO));
        }
        let request = Frame::request(op::BIND)
            .u8(1)
            .u8(0)
            .mounts(&mounts)
            .finish();
        let mut reader = proto::Reader(&request[proto::HEADER + 3..]);
        assert_eq!(reader.mounts().is_some(), mounts.len() <= 8);
    }
}
