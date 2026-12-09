import os
import pathlib
import select
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

ADAPTERS = r'''
mod absd_user {
    use std::ffi::{c_int, c_void};
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub const PLAIN_INPUT: u64 = 0x101;
    pub const DURABLE_STARTUP: u64 = 0x201;
    pub const DURABLE_INPUT: u64 = 0x202;
    pub const CONSOLE: u64 = 0x301;
    pub const VECTOR_ADDRESS: u64 = 0x8000_0000;

    unsafe extern "C" {
        fn mmap(address: *mut c_void, length: usize, protection: c_int,
                flags: c_int, fd: c_int, offset: isize) -> *mut c_void;
        fn mprotect(address: *mut c_void, length: usize, protection: c_int) -> c_int;
        fn munmap(address: *mut c_void, length: usize) -> c_int;
    }

    #[derive(Debug, Eq, PartialEq)]
    pub enum Error {
        Rights,
        Invalid,
        Other,
    }

    #[derive(Clone, Copy)]
    pub struct Console;

    impl Console {
        pub fn write_str(&self, text: &str) -> Result<(), ()> {
            use std::io::Write as _;
            let mut output = std::io::stdout();
            output.write_all(text.as_bytes()).map_err(|_| ())?;
            output.flush().map_err(|_| ())
        }
    }

    pub struct Pipe(u64);

    impl Pipe {
        pub fn from_raw(raw: u64) -> Self {
            Self(raw)
        }

        pub fn read_once(&self, buffer: &mut [u8]) -> Result<usize, Error> {
            use std::io::Read as _;
            match self.0 {
                PLAIN_INPUT | DURABLE_INPUT => {
                    std::io::stdin().read(buffer).map_err(|_| Error::Other)
                }
                DURABLE_STARTUP => {
                    const RECORD: &[u8] = b"ABSDSU01\x01\x00\x01\x01\x00\x00";
                    static OFFSET: AtomicUsize = AtomicUsize::new(0);
                    let offset = OFFSET.load(Ordering::Relaxed);
                    let count = buffer.len().min(RECORD.len() - offset);
                    buffer[..count].copy_from_slice(&RECORD[offset..offset + count]);
                    OFFSET.store(offset + count, Ordering::Relaxed);
                    Ok(count)
                }
                _ => Err(Error::Other),
            }
        }
    }

    pub struct Start {
        pub console: Console,
        pub handle: u64,
    }

    pub struct MultiStart<'a> {
        pub console: Console,
        pub handles: &'a [u64],
    }

    pub fn close(handle: u64) -> Result<(), Error> {
        if handle == DURABLE_STARTUP { Ok(()) } else { Err(Error::Other) }
    }

    pub mod broker {
        use super::{Error, Pipe};

        pub const MAX_STARTUP_BYTES: usize = 8 + 2 + 2 * 64 + 4096;
        pub const ROLE_STDIN: u8 = 1;

        pub struct Startup<'a> {
            record: &'a [u8],
        }

        impl<'a> Startup<'a> {
            pub fn parse(record: &'a [u8], vector_length: usize) -> Option<Self> {
                if record.get(..8)? != b"ABSDSU01" {
                    return None;
                }
                let roles = u16::from_le_bytes(record.get(8..10)?.try_into().ok()?) as usize;
                let args = 10 + 2 * roles;
                for index in 0..roles {
                    if *record.get(11 + 2 * index)? as usize >= vector_length {
                        return None;
                    }
                }
                if record.get(args..)? != [0, 0] {
                    return None;
                }
                Some(Self { record })
            }

            pub fn role(&self, role: u8, nth: usize) -> Option<usize> {
                let roles = u16::from_le_bytes(self.record.get(8..10)?.try_into().ok()?) as usize;
                (0..roles)
                    .map(|index| (self.record[10 + 2 * index], self.record[11 + 2 * index]))
                    .filter(|&(found, _)| found == role)
                    .nth(nth)
                    .map(|(_, slot)| slot as usize)
            }
        }

        pub fn read_to_end(pipe: Pipe, buffer: &mut [u8]) -> Result<usize, Error> {
            let mut length = 0;
            loop {
                if length == buffer.len() {
                    let mut probe = [0u8; 1];
                    return match pipe.read_once(&mut probe)? {
                        0 => Ok(length),
                        _ => Err(Error::Invalid),
                    };
                }
                match pipe.read_once(&mut buffer[length..])? {
                    0 => return Ok(length),
                    count => length += count,
                }
            }
        }
    }

    pub fn map(pages: usize) -> Result<*mut u8, Error> {
        assert_eq!(pages, 1);
        let address = unsafe { mmap(std::ptr::null_mut(), 4096, 1 | 2, 2 | 0x20, -1, 0) as *mut u8 };
        if address as isize == -1 { Err(Error::Other) } else { Ok(address) }
    }

    pub fn protect(address: *mut u8, pages: usize, executable: bool) -> Result<(), Error> {
        use std::io::Write as _;
        if let Ok(path) = std::env::var("EXECMEM_PROTECT_LOG") {
            let mut log = std::fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
            writeln!(log, "{}", if executable { "rx" } else { "rw" }).unwrap();
        }
        let valid = address as usize % 4096 == 0 && pages == 1;
        if !valid {
            return Err(Error::Invalid);
        }
        let mode = std::env::var("EXECMEM_MODE").expect("EXECMEM_MODE");
        if mode == "rights" {
            return Err(Error::Rights);
        }
        if mode == "late-rights" && executable {
            static RX_REQUESTS: AtomicUsize = AtomicUsize::new(0);
            if RX_REQUESTS.fetch_add(1, Ordering::Relaxed) != 0 {
                return Err(Error::Rights);
            }
        }
        let protection = if executable { 1 | 4 } else { 1 | 2 };
        if unsafe { mprotect(address as *mut c_void, 4096, protection) } == 0 {
            Ok(())
        } else {
            Err(Error::Other)
        }
    }

    pub fn unmap(address: *mut u8, pages: usize) -> Result<(), Error> {
        assert_eq!(pages, 1);
        if unsafe { munmap(address as *mut c_void, 4096) } == 0 {
            Ok(())
        } else {
            Err(Error::Other)
        }
    }
}
'''


class ExecMemoryConsumerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        directory = pathlib.Path(cls.temporary.name)
        consumer = (ROOT / "user/src/bin/exec_memory.rs").read_text()
        consumer = consumer.removeprefix("//! Native runtime-code consumer: write, RX, call, RW, repeat.\n")
        consumer = consumer.replace("#![no_std]\n", "").replace("#![no_main]\n", "")
        consumer = consumer.replace("absd_user::entry!(main);\n", "")
        consumer = consumer.replace("absd_user::multi_entry!(main);\n", "")
        if "fn main(start: Start) -> i32 {" in consumer:
            consumer = consumer.replace("fn main(start: Start) -> i32 {", "fn consumer_main(start: Start) -> i32 {")
            entry = "consumer_main(absd_user::Start { console: absd_user::Console, handle: absd_user::VECTOR_ADDRESS })"
        else:
            consumer = consumer.replace("fn main(start: MultiStart<'_>) -> i32 {", "fn consumer_main(start: MultiStart<'_>) -> i32 {")
            entry = '''match std::env::var("EXECMEM_LAUNCH").expect("EXECMEM_LAUNCH").as_str() {
                "plain" => consumer_main(absd_user::MultiStart {
                    console: absd_user::Console,
                    handles: &[absd_user::PLAIN_INPUT, absd_user::CONSOLE],
                }),
                "durable" => consumer_main(absd_user::MultiStart {
                    console: absd_user::Console,
                    handles: &[absd_user::DURABLE_STARTUP, absd_user::DURABLE_INPUT, 0x203, 0x204, absd_user::CONSOLE],
                }),
                _ => panic!("unknown launch shape"),
            }'''
        source = directory / "consumer.rs"
        source.write_text(
            ADAPTERS
            + consumer
            + "\nfn main() { std::process::exit(" + entry + "); }\n"
        )
        cls.binary = directory / "consumer"
        compiled = subprocess.run(
            ["rustc", "--edition=2024", str(source), "-o", str(cls.binary)],
            capture_output=True,
            text=True,
        )
        if compiled.returncode != 0:
            raise RuntimeError(compiled.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def consumer_env(self, mode, launch):
        log = pathlib.Path(self.temporary.name) / (self._testMethodName + ".protections")
        env = dict(
            os.environ,
            EXECMEM_MODE=mode,
            EXECMEM_LAUNCH=launch,
            EXECMEM_PROTECT_LOG=str(log),
        )
        return env, log

    def run_consumer(self, mode, launch="plain"):
        env, _ = self.consumer_env(mode, launch)
        return subprocess.run(
            [self.binary],
            env=env,
            input="exec-memory\n",
            capture_output=True,
            text=True,
        )

    def start_consumer(self, mode, launch):
        env, log = self.consumer_env(mode, launch)
        process = subprocess.Popen(
            [self.binary],
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return process, log

    def deliver_without_eof(self, process, log):
        process.stdin.write("exec-memory\n")
        process.stdin.flush()
        with self.assertRaises(subprocess.TimeoutExpired):
            process.wait(timeout=1)
        protections = log.read_text() if log.exists() else ""
        self.assertEqual(protections, "", "protection occurred before input EOF")
        ready, _, _ = select.select([process.stdout], [], [], 0)
        self.assertFalse(ready, "consumer produced a result before input EOF")

    def finish_input(self, process):
        process.stdin.close()
        stdout = process.stdout.read()
        stderr = process.stderr.read()
        status = process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()
        return status, stdout, stderr

    def test_plain_success_waits_for_eof_before_protection(self):
        process, log = self.start_consumer("allow", "plain")
        try:
            self.deliver_without_eof(process, log)
            status, stdout, stderr = self.finish_input(process)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        self.assertEqual(status, 0, stderr)
        self.assertEqual(stdout, "EXECMEM OK cycles=2\n")
        self.assertTrue(log.read_text().startswith("rx\n"))

    def test_durable_refusal_uses_role_stdin_and_waits_for_eof(self):
        process, log = self.start_consumer("rights", "durable")
        try:
            self.deliver_without_eof(process, log)
            status, stdout, stderr = self.finish_input(process)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        self.assertEqual(status, 0, stderr)
        self.assertEqual(stdout, "EXECMEM REFUSED authority=-1\n")
        self.assertEqual(log.read_text(), "rx\n")

    def test_durable_success_uses_role_stdin(self):
        result = self.run_consumer("allow", "durable")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "EXECMEM OK cycles=2\n")

    def test_first_valid_rights_is_the_named_refusal(self):
        result = self.run_consumer("rights")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "EXECMEM REFUSED authority=-1\n")

    def test_late_rights_after_a_successful_first_transition_fails_the_control(self):
        result = self.run_consumer("late-rights")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("EXECMEM FAILED protect-rx", result.stdout)
        self.assertNotIn("EXECMEM REFUSED", result.stdout)


if __name__ == "__main__":
    unittest.main()
