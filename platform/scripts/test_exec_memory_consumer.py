import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

ADAPTERS = r'''
mod absd_runtime {
    use std::ffi::{c_int, c_void};

    unsafe extern "C" {
        fn mmap(address: *mut c_void, length: usize, protection: c_int,
                flags: c_int, fd: c_int, offset: isize) -> *mut c_void;
        fn mprotect(address: *mut c_void, length: usize, protection: c_int) -> c_int;
        fn munmap(address: *mut c_void, length: usize) -> c_int;
    }

    pub fn map(pages: usize) -> *mut u8 {
        assert_eq!(pages, 1);
        unsafe { mmap(std::ptr::null_mut(), 4096, 1 | 2, 2 | 0x20, -1, 0) as *mut u8 }
    }

    pub fn protect(address: *mut u8, pages: usize, executable: bool) -> i64 {
        let valid = address as usize % 4096 == 0 && pages == 1;
        if !valid {
            if std::env::var_os("EXECMEM_MODE").is_some_and(|mode| mode == "malformed-rights") {
                return -1;
            }
            return -22;
        }
        match std::env::var("EXECMEM_MODE").as_deref() {
            Ok("rights") => -1,
            Ok("permit") | Ok("malformed-rights") => {
                let protection = if executable { 1 | 4 } else { 1 | 2 };
                if unsafe { mprotect(address as *mut c_void, 4096, protection) } == 0 { 0 } else { 1 }
            }
            Ok("late-rights") => {
                use std::sync::atomic::{AtomicUsize, Ordering};
                static RX_REQUESTS: AtomicUsize = AtomicUsize::new(0);
                if executable && RX_REQUESTS.fetch_add(1, Ordering::Relaxed) != 0 {
                    return -1;
                }
                let protection = if executable { 1 | 4 } else { 1 | 2 };
                if unsafe { mprotect(address as *mut c_void, 4096, protection) } == 0 { 0 } else { 1 }
            }
            mode => panic!("unknown EXECMEM_MODE {mode:?}"),
        }
    }

    pub fn unmap(address: *mut u8, pages: usize) {
        assert_eq!(pages, 1);
        assert_eq!(unsafe { munmap(address as *mut c_void, 4096) }, 0);
    }
}
'''


class ExecMemoryConsumerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        directory = pathlib.Path(cls.temporary.name)
        consumer = (ROOT / "src/bin/exec_memory.rs").read_text()
        consumer = consumer.removeprefix("#![feature(restricted_std)]\n")
        source = directory / "consumer.rs"
        source.write_text(ADAPTERS + consumer)
        cls.binary = directory / "consumer"
        subprocess.run(
            ["rustc", "--edition=2024", str(source), "-o", str(cls.binary)],
            check=True,
            capture_output=True,
            text=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def run_consumer(self, mode):
        return subprocess.run(
            [self.binary],
            env=dict(os.environ, EXECMEM_MODE=mode),
            capture_output=True,
            text=True,
        )

    def test_no_grant_rights_on_the_valid_request_is_the_named_refusal(self):
        result = self.run_consumer("rights")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "EXECMEM REFUSED authority=-1\n")

    def test_malformed_rights_is_not_accepted_as_the_no_grant_refusal(self):
        result = self.run_consumer("malformed-rights")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("EXECMEM FAILED invalid-refusal", result.stdout)
        self.assertNotIn("EXECMEM REFUSED", result.stdout)

    def test_late_rights_after_a_successful_first_transition_fails_the_control(self):
        result = self.run_consumer("late-rights")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("EXECMEM FAILED protect-rx", result.stdout)
        self.assertNotIn("EXECMEM REFUSED", result.stdout)

    def test_permitting_the_valid_request_does_not_satisfy_the_refusal_control(self):
        result = self.run_consumer("permit")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "EXECMEM OK cycles=2\n")
        self.assertNotIn("EXECMEM REFUSED", result.stdout)


if __name__ == "__main__":
    unittest.main()
