#!/usr/bin/env python3
import csv
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "time-census.py"


class TimeCensusTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "user" / "src").mkdir(parents=True)
        (self.root / "src").mkdir()
        (self.root / "abi" / "src").mkdir(parents=True)
        (self.root / "abi" / "src" / "syscall.rs").write_text(
            "pub const SYS_WRITE: u64 = 1;\npub const SYS_TIME: u64 = 17;\n"
        )
        self.source = self.root / "user" / "src" / "lib.rs"
        self.source.write_text("fn f() { time(); }\n")
        self.review = self.root / "review.tsv"
        self.census = self.root / "census.tsv"
        self.write_review(
            [
                [
                    "user/src/lib.rs:f:time#1",
                    "user/src/lib.rs:1",
                    "Timeout returns to the caller; no consequential action",
                    "R",
                    "expiry",
                    hashlib.sha256(b"fn f() { time(); }").hexdigest()[:16],
                    "yes",
                ]
            ]
        )
        self.run_census("generate")

    def tearDown(self):
        self.temp.cleanup()

    def write_review(self, rows):
        with self.review.open("w", newline="") as stream:
            writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
            writer.writerow(
                [
                    "site_id",
                    "deadline_arming_site",
                    "expiry_effect",
                    "class",
                    "action_basis",
                    "source_fingerprint",
                    "reviewed_by_reading",
                ]
            )
            writer.writerows(rows)

    def run_census(self, command, expect=0, extra=()):
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                command,
                "--root",
                str(self.root),
                "--review",
                str(self.review),
                "--census",
                str(self.census),
                *extra,
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(result.returncode, expect, result.stdout)
        return result

    def assert_missing_review(self, source, site_id):
        self.source.write_text(source)
        result = self.run_census("check", expect=1)
        self.assertIn("missing review", result.stdout)
        self.assertIn(site_id, result.stdout)

    def test_new_time_consumer_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\nfn added() { sleep(1); }\n",
            "user/src/lib.rs:added:sleep#1",
        )

    def test_raw_time_syscall_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\n"
            "fn added() { unsafe { syscall3(SYS_TIME, 0, 0, 0) }; }\n",
            "user/src/lib.rs:added:syscall3:SYS_TIME#1",
        )

    def test_dynamic_generic_syscall_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\n"
            "fn added(number: u64) { unsafe { syscall3(number, 0, 0, 0) }; "
            "unsafe { syscall3(SYS_FUTURE_TIME, 0, 0, 0) }; }\n",
            "user/src/lib.rs:added:syscall3:dynamic#2",
        )

    def test_direct_tick_read_without_review_fails(self):
        (self.root / "src" / "added.rs").write_text(
            "fn added() { timer_ticks.load(Ordering::Relaxed); "
            "unsafe { core::arch::asm!(\"mrs {}, cntpct_el0\", out(reg) now); }; }\n"
        )
        result = self.run_census("check", expect=1)
        self.assertIn("missing review", result.stdout)
        self.assertIn("src/added.rs:added:timer_ticks#1", result.stdout)
        self.assertIn("src/added.rs:added:cntpct_el0#1", result.stdout)

    def test_scoped_duration_wrapper_without_review_fails(self):
        (self.root / "user" / "src" / "mwm_jobs.rs").write_text(
            "fn poll_job(io: &mut JobIo) { io.wait(child, 1); }\n"
        )
        result = self.run_census("check", expect=1)
        self.assertIn("missing review", result.stdout)
        self.assertIn("user/src/mwm_jobs.rs:poll_job:wait#1", result.stdout)

    def test_user_raw_counter_without_review_fails(self):
        self.source.write_text(
            "fn f() { time(); }\nfn added() { ticks(); unsafe { core::arch::x86_64::_rdtsc() }; }\n"
        )
        result = self.run_census("check", expect=1)
        self.assertIn("missing review", result.stdout)
        self.assertIn("user/src/lib.rs:added:ticks#1", result.stdout)
        self.assertIn("user/src/lib.rs:added:rdtsc#1", result.stdout)

    def test_baseline_reports_new_sites_without_forgiving_old_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "user/src").mkdir(parents=True)
            (base / "abi/src").mkdir(parents=True)
            (base / "abi/src/syscall.rs").write_bytes((self.root / "abi/src/syscall.rs").read_bytes())
            (base / "CENSUS-REVIEW.tsv").write_bytes(self.review.read_bytes())
            (base / "CENSUS.tsv").write_bytes(self.census.read_bytes())
            old = self.source.read_text() + "fn old() { time(); }"
            (base / "user/src/lib.rs").write_text(old)
            extra = ["--baseline-root", str(base)]
            self.source.write_text(old)
            same = self.run_census("check", expect=1, extra=extra)
            self.assertIn("new since baseline: 0", same.stdout)
            self.assertIn("missing review: user/src/lib.rs:old:time#1", same.stdout)
            for replacement, name in [("fn new() { time(); }", "new"),
                                      ("fn old() { let t = time(); }", "old")]:
                self.source.write_text("fn f() { time(); }\n" + replacement)
                changed = self.run_census("check", expect=1, extra=extra)
                self.assertIn("new since baseline: 3", changed.stdout)
                prefix = "+" if name == "new" else "~"
                self.assertIn(f"{prefix} missing review: user/src/lib.rs:{name}:time#1", changed.stdout)
            self.source.write_text("fn f() { time(); }\n")
            self.assertIn("0 unreviewed errors", self.run_census("check", extra=extra).stdout)

    def test_counter_index_is_not_a_clock(self):
        path = self.root / "src" / "input.rs"
        selector = """
            #[derive(PartialEq)]
            enum Channel { A, B }
            impl Channel {
                fn counter(self) -> usize { usize::from(self != Self::A) }
            }
            fn count(c: Channel) -> usize { c.counter() }
        """
        path.write_text(selector)
        self.run_census("check")
        path.write_text(selector.replace("A, B }", "A, B(u8) } const N: usize = 2;"))
        self.run_census("check")
        path.write_text(selector.replace("usize::from(self != Self::A)", "clock() as usize"))
        self.assertIn("missing review: src/input.rs:count:counter#1",
                      self.run_census("check", expect=1).stdout)
        path.write_text(selector.replace("#[derive(PartialEq)]", ""))
        self.assertIn("missing review: src/input.rs:count:counter#1",
                      self.run_census("check", expect=1).stdout)
        path.write_text(selector + "fn counter() -> u64 { ticks() } fn sample() { counter(); }")
        self.assertIn("missing review: src/input.rs:sample:counter#1",
                      self.run_census("check", expect=1).stdout)

    def test_kernel_counter_wrapper_without_review_fails(self):
        (self.root / "src" / "added.rs").write_text(
            "fn added() { tsc(); ordered_tsc(); cycles(); counter(); frequency(); "
            "wait(); poll_for_tick(); wait_tick(); }\n"
        )
        result = self.run_census("check", expect=1)
        self.assertIn("missing review", result.stdout)
        for api in ["tsc", "ordered_tsc", "cycles", "counter", "frequency", "wait", "poll_for_tick", "wait_tick"]:
            self.assertIn(f"src/added.rs:added:{api}#1", result.stdout)

    def test_array_argument_does_not_hide_enclosing_function(self):
        self.assert_missing_review(
            "fn f() { time(); }\nfn execute(command: [u32; 16]) { sleep(1); }\n",
            "user/src/lib.rs:execute:sleep#1",
        )

    def test_stale_review_fails(self):
        self.source.write_text("fn f() {}\n")
        result = self.run_census("check", expect=1)
        self.assertIn("stale review", result.stdout)
        self.assertIn("user/src/lib.rs:f:time#1", result.stdout)

    def test_comments_and_strings_are_not_call_sites(self):
        self.source.write_text(
            "fn f() { time(); }\n"
            "// sleep(1);\n"
            "fn text() { let _ = \"wait_timeout(None, 1)\"; }\n"
            "fn not_timed() { unsafe { syscall3(999, 0, 0, 0) }; "
            "unsafe { syscall3(absd_abi::syscall::SYS_WRITE, 0, 0, 0) }; }\n"
        )
        self.run_census("generate")
        with self.census.open(newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        self.assertEqual([row["site_id"] for row in rows], ["user/src/lib.rs:f:time#1"])

    def test_hex_time_syscall_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\nfn added() { unsafe { syscall3(0x11, 0, 0, 0) }; }\n",
            "user/src/lib.rs:added:syscall:0x11#1",
        )

    def test_unknown_qualified_constant_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\n"
            "fn added() { unsafe { syscall3(absd_abi::syscall::SYS_FUTURE_TIME, 0, 0, 0) }; }\n",
            "user/src/lib.rs:added:syscall3:dynamic#1",
        )

    def test_inline_assembly_time_syscall_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\n"
            "fn added() { unsafe { core::arch::asm!(\"int 0x80\", inout(\"rax\") 17 => result); }; }\n",
            "user/src/lib.rs:added:asm-syscall:17#1",
        )

    def test_character_literal_does_not_hide_time_call(self):
        self.source.write_text("fn f() { let q = '\\''; time(); }\n")
        result = self.run_census("check", expect=1)
        self.assertIn("user/src/lib.rs:f:time#1", result.stdout)
        self.assertNotIn("0 unreviewed errors", result.stdout)

    def test_same_api_replacement_invalidates_source_identity(self):
        self.source.write_text("fn f() { let changed = time(); }\n")
        result = self.run_census("check", expect=1)
        self.assertIn("source identity changed", result.stdout)
        self.assertIn("user/src/lib.rs:f:time#1", result.stdout)

    def test_reviewed_wrapper_aliases_without_rows_fail(self):
        (self.root / "src" / "virtio_sound.rs").write_text(
            "fn bounded() { tsc_ordered(); clock(); capture(); tick_wait::progress(); due(); }\n"
        )
        (self.root / "user" / "src" / "freebsd.rs").write_text(
            "fn ended() { wait_outcome_pc(child, ticks); }\nfn serve() { ended(1); }\n"
        )
        (self.root / "user" / "src" / "service_control_tests.rs").write_text(
            "fn test() { write_bounded(); wait_ticks(); operator_frame_wait_ticks(); }\n"
        )
        (self.root / "user" / "src" / "bin" / "disclosure_probe.rs").parent.mkdir(parents=True, exist_ok=True)
        (self.root / "user" / "src" / "bin" / "disclosure_probe.rs").write_text(
            "fn raw(number: u64, a0: u64, a1: u64, a2: u64) -> i64 { unsafe { syscall3(number, a0, a1, a2) } }\n"
            "fn wait_words() { raw(SYS_WAIT, child, record, 0); }\n"
        )
        result = self.run_census("check", expect=1)
        for site_id in [
            "src/virtio_sound.rs:bounded:tsc_ordered#1",
            "src/virtio_sound.rs:bounded:clock#1",
            "src/virtio_sound.rs:bounded:capture#1",
            "src/virtio_sound.rs:bounded:progress#1",
            "src/virtio_sound.rs:bounded:due#1",
            "user/src/freebsd.rs:serve:ended#1",
            "user/src/service_control_tests.rs:test:write_bounded#1",
            "user/src/service_control_tests.rs:test:wait_ticks#1",
            "user/src/service_control_tests.rs:test:operator_frame_wait_ticks#1",
            "user/src/bin/disclosure_probe.rs:wait_words:raw#1",
        ]:
            self.assertIn(site_id, result.stdout)

    def test_application_scale_deadline_and_wrapper_sites_are_consequential(self):
        with (REPO / "CENSUS.tsv").open(newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        app_scale = [row for row in rows if row["site"].startswith("user/src/smp_app_scale_fixture.rs:")]
        deadline = [row for row in app_scale if row["api"] == "deadline"]
        wrappers = [row for row in app_scale if row["api"] == "fixture_deadline"]
        self.assertEqual(len(deadline), 3)
        self.assertEqual(len(wrappers), 9)
        self.assertIn("user/src/smp_app_scale_fixture.rs:fixture_deadline:deadline#1", {row["site_id"] for row in deadline})
        for row in deadline + wrappers:
            self.assertEqual((row["class"], row["action_basis"]), ("C", "expiry"))
            self.assertIn("application-scale", row["expiry_effect"])
            self.assertIn("exit 87", row["expiry_effect"])
        polls = {row["site_id"]: row for row in app_scale}
        for site_id in [
            "user/src/smp_app_scale_fixture.rs:controller:wait_timeout#1",
            "user/src/smp_app_scale_fixture.rs:feed_input:write_timeout#1",
            "user/src/smp_app_scale_fixture.rs:drain_output:read_timeout#1",
            "user/src/smp_app_scale_fixture.rs:supervisor_inner:wait_timeout#1",
        ]:
            row = polls[site_id]
            self.assertEqual((row["class"], row["action_basis"]), ("R", "expiry"))
            self.assertIn("TRANSFER_TIMEOUT_TICKS", row["deadline_arming_site"])
            self.assertIn("Error::Timeout", row["expiry_effect"])
            self.assertIn("retr", row["expiry_effect"])

    def test_post_kill_logger_reap_refusal_is_consequential(self):
        with (REPO / "CENSUS.tsv").open(newline="") as stream:
            rows = {row["site_id"]: row for row in csv.DictReader(stream, delimiter="\t")}
        early = rows["user/src/bin/init.rs:logd_finish:wait_timeout#1"]
        post_kill = rows["user/src/bin/init.rs:logd_finish:wait_timeout#2"]
        self.assertEqual(early["class"], "R")
        self.assertEqual(post_kill["class"], "C")
        self.assertIn("SERVED RECOVERY REFUSED", post_kill["expiry_effect"])
        self.assertIn("99", post_kill["expiry_effect"])

    def test_renamed_clock_import_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\n"
            "mod clock { pub fn read() -> u64 { unsafe { core::arch::x86_64::_rdtsc() } } }\n"
            "use clock::read as tick_alias;\n"
            "fn added() { tick_alias(); }\n",
            "user/src/lib.rs:added:tick_alias#1",
        )

    def test_renamed_sleep_import_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\n"
            "mod api { pub fn sleep(ticks: u64) { unsafe { syscall3(SYS_SLEEP, ticks, 0, 0); } } }\n"
            "use api::sleep as rest;\n"
            "fn added() { rest(1); }\n",
            "user/src/lib.rs:added:rest#1",
        )

    def test_renamed_generic_syscall_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\n"
            "mod arch { pub unsafe fn syscall3(number: u64, a0: u64, a1: u64, a2: u64) -> i64 { "
            "let raw: i64; unsafe { core::arch::asm!(\"int 0x80\", inout(\"rax\") number => raw); } raw } }\n"
            "use arch::syscall3 as raw3;\n"
            "fn added() { unsafe { raw3(SYS_TIME, 0, 0, 0) }; }\n",
            "user/src/lib.rs:added:syscall3:SYS_TIME#1",
        )

    def test_local_constant_generic_syscall_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\n"
            "const INFO: u64 = 17;\n"
            "fn added() { unsafe { syscall3(INFO, 0, 0, 0) }; }\n",
            "user/src/lib.rs:added:syscall3:INFO#1",
        )

    def test_aarch64_generic_syscall_without_review_fails(self):
        self.assert_missing_review(
            "fn f() { time(); }\n"
            "fn added() { unsafe { core::arch::asm!(\"mov x8, #17\", \"svc #0\"); }; }\n",
            "user/src/lib.rs:added:asm-syscall:17#1",
        )

    def test_caller_deadline_is_discovered_through_a_lock_wrapper(self):
        self.source.write_text(
            "fn acquire_until(cpu: u8, deadline: u64) { spin(cpu, deadline); }\n"
            "fn caller() { acquire_until(0, 10); }\n"
        )
        self.run_census("generate", expect=1)
        with self.census.open(newline="") as stream:
            rows = {row["site_id"] for row in csv.DictReader(stream, delimiter="\t")}
        self.assertIn("user/src/lib.rs:caller:acquire_until#1", rows)

    def test_unresolved_alias_fails_closed(self):
        self.source.write_text(
            "fn f() { time(); }\n"
            "use missing::time as later;\n"
            "fn added() { later(); }\n"
        )
        result = self.run_census("check", expect=1)
        self.assertIn("unresolved alias: user/src/lib.rs:later", result.stdout)

    def test_bounded_wrapper_and_decision_sites_are_present(self):
        with (REPO / "CENSUS.tsv").open(newline="") as stream:
            rows = {row["site_id"]: row for row in csv.DictReader(stream, delimiter="\t")}
        expected = {
            "user/src/init_suite.rs:verify_client_service:wait_service_state#1": ("C", "client service state timeout"),
            "src/sched.rs:wake_sleepers:expired_bound_end#1": ("C", "bound subtree"),
            "src/sched.rs:wake_sleepers:timeout_completion#1": ("R", "readable"),
        }
        for site_id, (cls, effect) in expected.items():
            self.assertTrue(site_id in rows, site_id)
            self.assertEqual((rows[site_id]["class"], rows[site_id]["action_basis"]), (cls, "expiry"))
            self.assertIn(effect, rows[site_id]["expiry_effect"])

    def test_consequential_review_spot_checks(self):
        with (REPO / "CENSUS.tsv").open(newline="") as stream:
            rows = {row["site_id"]: row for row in csv.DictReader(stream, delimiter="\t")}
        expected = {
            "src/virtio_sound.rs:bounded:tsc_ordered#1": ("C", "expiry"),
            "user/src/freebsd.rs:serve:ended#1": ("R", "expiry"),
            "user/src/freebsd.rs:serve:ended#2": ("C", "expiry"),
            "user/src/bin/init.rs:logd_spawn:wait_timeout#1": ("C", "expiry"),
            "user/src/bin/init.rs:reap_adopted_orphans:wait_timeout#1": ("R", "expiry"),
            "src/syscalls.rs:civil_info:now#1": ("C", "non-expiry"),
            "user/src/bin/init.rs:service_request:time#1": ("C", "expiry"),
        }
        for site_id, (cls, basis) in expected.items():
            self.assertIn(site_id, rows)
            self.assertEqual((rows[site_id]["class"], rows[site_id]["action_basis"]), (cls, basis))
            self.assertEqual(rows[site_id]["reviewed_by_reading"], "yes")

    def test_repository_census_is_complete_and_current(self):
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "check",
                "--root",
                str(REPO),
                "--review",
                str(REPO / "CENSUS-REVIEW.tsv"),
                "--census",
                str(REPO / "CENSUS.tsv"),
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)


class ScopedAliasTest(unittest.TestCase):
    BASELINE = """\
#![allow(dead_code, unused_imports)]
pub mod added;
pub mod relay;
pub fn reviewed() -> u64 { unsafe { core::arch::x86_64::_rdtsc() } }
pub fn unrelated() -> u64 { 0 }
pub fn via_kernel() -> u64 { unsafe { syscall3(17, 0, 0, 0) as u64 } }
pub fn sleep(_ticks: u64) -> i64 { unsafe { syscall3(14, 0, 0, 0) } }
pub unsafe fn syscall3(number: u64, _a: u64, _b: u64, _c: u64) -> i64 {
    let raw: i64;
    unsafe { core::arch::asm!("int 0x80", inout("rax") number => raw); }
    raw
}
fn main() {}
"""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "user" / "src").mkdir(parents=True)
        self.source = self.root / "user" / "src" / "lib.rs"
        self.source.write_text(self.BASELINE)
        self.added = self.root / "user" / "src" / "added.rs"
        self.relay = self.root / "user" / "src" / "relay.rs"
        self.review = self.root / "review.tsv"
        self.census = self.root / "baseline.tsv"
        self.seed()

    def tearDown(self):
        self.temp.cleanup()

    def run_census(self, command, allow_unreviewed=False):
        command_line = [
            sys.executable,
            "-I",
            str(SCRIPT),
            command,
            "--root",
            str(self.root),
            "--review",
            str(self.review),
            "--census",
            str(self.census),
        ]
        if allow_unreviewed:
            command_line.append("--allow-unreviewed")
        return subprocess.run(
            command_line,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )

    def seed(self, added=""):
        self.added.write_text(added + "\n")
        self.relay.write_text("\n")
        generated = self.run_census("generate", allow_unreviewed=True)
        self.assertEqual(generated.returncode, 0, generated.stdout)
        with self.census.open(newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        fields = [
            "site_id",
            "deadline_arming_site",
            "expiry_effect",
            "class",
            "action_basis",
            "source_fingerprint",
            "reviewed_by_reading",
        ]
        with self.review.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields, delimiter="\t", lineterminator="\n")
            writer.writeheader()
            for row in rows:
                row.update(
                    expiry_effect="Baseline primitive or entry; compile-only fixture.",
                    reviewed_by_reading="yes",
                )
                writer.writerow({name: row[name] for name in fields})
        regenerated = self.run_census("generate")
        self.assertEqual(regenerated.returncode, 0, regenerated.stdout)
        checked = self.run_census("check")
        self.assertEqual(checked.returncode, 0, checked.stdout)

    def check_added(self, source, relay=""):
        self.added.write_text(source + "\n")
        self.relay.write_text(relay + "\n")
        result = self.run_census("check")
        self.assertEqual(result.returncode, 1, result.stdout)
        return result

    def test_local_function_value_without_review_fails(self):
        result = self.check_added("pub fn check() { let read = crate::reviewed; read(); }")
        self.assertIn("missing review: user/src/added.rs:check:read#1", result.stdout)

    def test_qualified_reexport_without_review_fails(self):
        result = self.check_added(
            "pub fn check() { crate::relay::sample(); }",
            "pub use crate::reviewed as sample;",
        )
        self.assertIn("missing review: user/src/added.rs:check:sample#1", result.stdout)

    def test_unresolved_qualified_module_alias_fails_closed(self):
        result = self.check_added("use crate::missing as relay;\npub fn check() { relay::sample(); }")
        self.assertIn("unresolved alias: user/src/added.rs:relay", result.stdout)

    def test_function_scoped_import_without_review_fails(self):
        result = self.check_added(
            "pub fn check() { use crate::reviewed as invoke; invoke(); }\n"
            "pub fn other() { use crate::unrelated as invoke; invoke(); }"
        )
        self.assertIn("missing review: user/src/added.rs:check:invoke#1", result.stdout)

    def test_function_scoped_selector_without_review_fails(self):
        result = self.check_added(
            "use crate::syscall3;\n"
            "pub fn unrelated() { const CHOICE: u64 = 1; let _ = CHOICE; }\n"
            "pub fn check() { const CHOICE: u64 = 17; unsafe { syscall3(CHOICE, 0, 0, 0) }; }"
        )
        self.assertIn("missing review: user/src/added.rs:check:syscall3:CHOICE#1", result.stdout)

    def test_rebound_timing_target_invalidates_source_identity(self):
        initial = "use crate::reviewed as measure;\npub fn check() { measure(); }"
        self.seed(initial)
        result = self.check_added(initial.replace("crate::reviewed", "crate::via_kernel"))
        self.assertIn("source identity changed: user/src/added.rs:check:measure#1", result.stdout)


if __name__ == "__main__":
    unittest.main()
