//! Exercise the real control consumer with pending bytes on a host pipe.
use super::*;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;

struct Child {
    stdout: File,
    request: Option<ControlRequest>,
    replies: Vec<(u8, String)>,
}
impl SessionChild for Child {
    fn read_stdout(&mut self, bytes: &mut [u8]) -> io::Result<Option<usize>> {
        match self.stdout.read(bytes) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            result => result.map(Some),
        }
    }
    fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(None)
    }
    fn write_stdin(&mut self, bytes: &[u8]) -> io::Result<Option<usize>> {
        Ok(Some(bytes.len()))
    }
    fn close_stdin(&mut self) {}
    fn try_wait(&mut self) -> io::Result<Option<Exit>> {
        Ok(None)
    }
    fn terminate(&mut self) {}
    fn control_request(&mut self, _: Instant) -> Result<Option<ControlRequest>, String> {
        Ok(self.request.take())
    }
    fn control_reply(&mut self, status: u8, text: &str) {
        self.replies.push((status, text.into()));
    }
}
struct NoSpawn;
impl Spawner for NoSpawn {
    type Child = Child;
    fn spawn(&mut self, _: &Command, _: Option<&Terminal>) -> io::Result<Child> {
        panic!()
    }
    fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> {
        panic!()
    }
}
fn connection(mode: u8, pty: bool) -> (Connection<Child>, File) {
    let mut descriptors = [-1; 2];
    // Anonymous pipes need no listener or socket permission. Both descriptors
    // are newly owned here and transferred exactly once into File custody.
    assert_eq!(
        unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
        0
    );
    let reader = unsafe { File::from_raw_fd(descriptors[0]) };
    let writer = unsafe { File::from_raw_fd(descriptors[1]) };
    let mut connection = Connection::new(145, Instant::now());
    connection.session.child = Some(Child {
        stdout: reader,
        request: Some(ControlRequest::InputMode(mode, Vec::new())),
        replies: Vec::new(),
    });
    if pty {
        connection.session.tty = Some(LineDiscipline::new());
    }
    (connection, writer)
}

#[test]
fn prompt_enable_waits_for_pending_stdout_and_partial_delivery() {
    for mode in [1, 2] {
        let (mut connection, mut writer) = connection(mode, true);
        writer.write_all(b"LINE:0\n").unwrap();
        assert!(connection.control(&mut NoSpawn, Instant::now()));
        assert!(
            connection
                .session
                .child
                .as_ref()
                .unwrap()
                .replies
                .is_empty(),
            "prompt acknowledged while the previous command's stdout is pending"
        );
        assert_eq!(connection.session.echo, b"LINE:0\r\n");
        // An unavailable/short client write must not allow enable to jump
        // ahead of the remainder or acknowledge the shell's next prompt.
        connection.session.echo.drain(..3);
        connection.control(&mut NoSpawn, Instant::now());
        assert_eq!(connection.session.echo, b"E:0\r\n");
        assert!(
            connection
                .session
                .child
                .as_ref()
                .unwrap()
                .replies
                .is_empty()
        );
        connection.session.echo.clear();
        connection.control(&mut NoSpawn, Instant::now());
        assert_eq!(connection.session.echo, b"\x1b[?2004h");
        assert_eq!(
            connection.session.child.as_ref().unwrap().replies,
            [(0, "paste-record-v2".into())]
        );
    }
}

#[test]
fn deferred_prompt_preserves_candidates_for_the_real_line_discipline() {
    let (mut connection, mut writer) = connection(1, true);
    connection.session.child.as_mut().unwrap().request = Some(ControlRequest::InputMode(
        1,
        ["diff", "dirname", "dmesg", "ifconfig"].map(str::to_string).to_vec(),
    ));
    writer.write_all(b"previous output\n").unwrap();
    connection.control(&mut NoSpawn, Instant::now());
    assert!(connection.session.child.as_ref().unwrap().replies.is_empty());
    connection.session.echo.clear();
    connection.control(&mut NoSpawn, Instant::now());
    assert_eq!(connection.session.child.as_ref().unwrap().replies.len(), 1);
    connection.session.echo.clear();

    let prefix = connection.log_prefix.clone();
    connection.session.terminal_input(Some(b"ifc\t"), &prefix, 0);
    assert!(connection.session.stdin.is_empty(), "Tab must not submit the draft");
    assert_eq!(connection.session.echo, b"ifconfig");
    connection.session.terminal_input(Some(b"\r"), &prefix, 0);
    assert_eq!(connection.session.stdin, b"ifconfig\n");
}

#[test]
fn cancellation_notice_follows_pending_stdout_and_precedes_the_prompt() {
    let (mut connection, mut writer) = connection(0, true);
    {
        let tty = connection.session.tty.as_mut().unwrap();
        tty.set_prompt_mode(1);
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        tty.input(b"ech\x03late\r", &mut child, &mut echo);
        assert!(tty.input_cancelled());
    }
    assert!(connection.control(&mut NoSpawn, Instant::now())); // the mode-0 pause
    connection.session.echo.clear();
    // The interrupted command's output is still in the pipe when the shell
    // asks to rearm; the notice may not jump ahead of it.
    writer.write_all(b"LINE:0\n").unwrap();
    connection.session.child.as_mut().unwrap().request = Some(ControlRequest::InputMode(1, Vec::new()));
    connection.control(&mut NoSpawn, Instant::now());
    assert_eq!(connection.session.echo, b"LINE:0\r\n");
    assert_eq!(connection.session.child.as_ref().unwrap().replies.len(), 1, "only the pause is acknowledged");
    connection.session.echo.clear();
    connection.control(&mut NoSpawn, Instant::now());
    assert_eq!(
        connection.session.echo,
        b"\x1b[?2004hterminal: discarded 5 bytes typed while input was cancelled; enter them again\r\n"
    );
    assert_eq!(connection.session.child.as_ref().unwrap().replies.len(), 2);
    // The shell writes its prompt only after this reply. Child output is
    // not forwarded while echo is pending (pump: "!s.echo.is_empty()"),
    // so the prompt cannot precede or split the notice.
    writer.write_all(b"absd$ ").unwrap();
    connection.control(&mut NoSpawn, Instant::now());
    assert!(connection.session.echo.ends_with(b"enter them again\r\n"));
}

#[test]
fn prompt_output_draining_is_bounded_and_preserves_multiple_chunks() {
    let (mut connection, mut writer) = connection(1, true);
    writer.write_all(&vec![b'x'; CHUNK + 17]).unwrap();
    writer.write_all(b"\n").unwrap();
    let mut delivered = Vec::new();
    for _ in 0..10 {
        connection.control(&mut NoSpawn, Instant::now());
        if !connection
            .session
            .child
            .as_ref()
            .unwrap()
            .replies
            .is_empty()
        {
            break;
        }
        assert!(!connection.session.echo.is_empty());
        assert!(connection.session.echo.len() <= CHUNK * 2);
        delivered.append(&mut connection.session.echo);
    }
    assert_eq!(
        delivered,
        [vec![b'x'; CHUNK + 17], b"\r\n".to_vec()].concat()
    );
    assert_eq!(connection.session.echo, b"\x1b[?2004h");
    assert_eq!(connection.session.child.as_ref().unwrap().replies.len(), 1);
}

#[test]
fn empty_prompt_reply_need_not_wait_for_queued_mode_echo() {
    let (mut connection, _writer) = connection(1, true);
    connection.session.echo.extend_from_slice(b"\x1b[?2004l");
    connection.control(&mut NoSpawn, Instant::now());
    assert_eq!(connection.session.child.as_ref().unwrap().replies.len(), 1);
    assert_eq!(connection.session.echo, b"\x1b[?2004l\x1b[?2004h");
}

#[test]
fn empty_prompt_non_pty_and_command_mode_keep_immediate_replies() {
    for (mode, pty, output) in [
        (1, true, false),
        (2, true, false),
        (1, false, true),
        (0, true, true),
    ] {
        let (mut connection, mut writer) = connection(mode, pty);
        if output {
            writer.write_all(b"pending\n").unwrap();
        }
        connection.control(&mut NoSpawn, Instant::now());
        assert_eq!(connection.session.child.as_ref().unwrap().replies.len(), 1);
        if output {
            let mut bytes = [0; 8];
            assert_eq!(
                connection
                    .session
                    .child
                    .as_mut()
                    .unwrap()
                    .read_stdout(&mut bytes)
                    .unwrap(),
                Some(8)
            );
            assert_eq!(&bytes, b"pending\n");
        }
    }
}

#[test]
fn continuously_busy_pipe_cannot_withhold_prompt_reply() {
    for mode in [1, 2] {
        let (mut connection, mut writer) = connection(mode, true);
        let mut delivered = Vec::new();
        let mut replied = false;
        // Deterministically model a detached writer that never stops: refill
        // the real pipe before every consumer turn. There is never an empty
        // read on which the old unbounded drain could finish. The watchdog
        // makes the baseline fail without leaving a thread/process behind.
        for _ in 0..1024 {
            writer.write_all(&[b'x'; 4096]).unwrap();
            connection.control(&mut NoSpawn, Instant::now());
            delivered.append(&mut connection.session.echo);
            if !connection
                .session
                .child
                .as_ref()
                .unwrap()
                .replies
                .is_empty()
            {
                replied = true;
                break;
            }
        }
        assert!(
            replied,
            "a continuously writing pipe withheld the prompt reply"
        );
        assert!(delivered.ends_with(b"\x1b[?2004h"));
        assert!(delivered[..delivered.len() - 8].iter().all(|b| *b == b'x'));
        // The reply was issued with the producer still busy, rather than
        // relying on EOF or an accidental scheduling gap in its output.
        let mut pending = [0; 4096];
        assert_eq!(
            connection
                .session
                .child
                .as_mut()
                .unwrap()
                .read_stdout(&mut pending)
                .unwrap(),
            Some(4096)
        );
        assert_eq!(pending, [b'x'; 4096]);
        assert_eq!(
            connection.session.child.as_ref().unwrap().replies,
            [(0, "paste-record-v2".into())]
        );
    }
}

#[test]
fn finite_large_output_still_precedes_prompt_enable() {
    for mode in [1, 2] {
        let (mut connection, mut writer) = connection(mode, true);
        let mut delivered = Vec::new();
        // A finite 256KiB producer, with real pipe backpressure between
        // chunks. This is deliberately independent of the production cap.
        for _ in 0..64 {
            writer.write_all(&[b'x'; 4096]).unwrap();
            connection.control(&mut NoSpawn, Instant::now());
            assert!(
                connection
                    .session
                    .child
                    .as_ref()
                    .unwrap()
                    .replies
                    .is_empty()
            );
            delivered.append(&mut connection.session.echo);
        }
        connection.control(&mut NoSpawn, Instant::now());
        delivered.append(&mut connection.session.echo);
        assert_eq!(
            delivered,
            [vec![b'x'; 262_144], b"\x1b[?2004h".to_vec()].concat()
        );
        assert_eq!(
            connection.session.child.as_ref().unwrap().replies,
            [(0, "paste-record-v2".into())]
        );
    }
}
