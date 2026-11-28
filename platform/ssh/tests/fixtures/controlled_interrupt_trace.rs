// Inserted only into a private test copy of the existing Connection test module.
#[test]
fn observer_contract_controlled_foreground_trace() {
    let out = std::path::PathBuf::from(std::env::var_os("ABSD_INTERRUPT_TRACE_OUT").expect("trace output"));
    let commands: [&[u8]; 4] = [b"sshtest sleep 600000\r", b"cat\r",
                              b"sshtest sleep 600000 | cat\r", b"sshtest sleep 600000\r"];
    for (index, command) in commands.into_iter().enumerate() {
        let (mut conn, retired) = connection();
        mode(&mut conn, 1);
        conn.session.echo.clear();
        input(&mut conn, command);
        conn.session.stdin.clear();
        mode(&mut conn, 0);
        conn.session.echo.clear();
        if index == 1 {
            input(&mut conn, b"typed\r");
            conn.session.stdin.clear();
            conn.session.echo.clear();
        }
        assert!(input(&mut conn, b"\x03").interrupt);
        let mut trace = std::mem::take(&mut conn.session.echo);
        conn.session.stdin.clear(); // the controlled reader consumes its cancellation wake
        // The source-derived interactive cancel/drain/next-prompt requests.
        for value in [1, 0, 1] {
            mode(&mut conn, value);
            trace.extend(std::mem::take(&mut conn.session.echo));
        }
        trace.extend_from_slice(absd_sh::PROMPT.as_bytes());
        assert!(!retired.get());
        std::fs::write(out.join(format!("case-{index}.bin")), trace).unwrap();
    }
}
