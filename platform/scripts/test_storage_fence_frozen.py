#!/usr/bin/env python3
"""Exercise the real frozen checker on reviewed files and structural mutants.

Uses one temporary Git repository and immutable historical base-file fixtures.
No component Git history, build, guest, network, or source-checkout edits are
needed. Run with python3 -B -I.
"""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
CHECKER = "scripts/check-storage-fence-frozen.py"
# Independently reviewed fixtures (#94/#119 and steward2052 authority check).
# PTY oracle review: steward Claude git-0a, 2026-11-06 01:34Z.
# outbox/20261106T0133Z-steward-paste-oracle-accept-01a1aa59.md
# Patch SHA256 01bb61f97a9eb59aad45fc9511bb3db790e5e5e8d89c392a629e4ea56afd02f3.
# Only live PTY mode bytes changed; historical frozen fixtures stay pinned.
# Combined LOGD + PTY blobs accepted by steward git-0a, 2026-11-06 01:41Z:
# outbox/20261106T0141Z-steward-combined-blobs-accept-01a1aa64.md
# COMBINED-LIVE-BLOBS.patch SHA256 081bc4003474b2bf2c08af2a62a2a73be67991cb5165b0a7260495529872a9da.
# Capacity/profile oracle review: Claude git-0a, 2026-11-06.
# CAPACITY-INDEPENDENT-REVIEW-claude-git0a.md SHA256
# a48e6380453e30ea0974c303a0f7d67be42c9ef2bd0d7e2ba9c91c88c8fdf400.
# Only the two exact reviewed live blobs advance; historical fixtures stay pinned.
# Journal inventory oracle: Claude git-0a ACCEPT, 2026-11-06.
# journal-oracle01/INDEPENDENT-REVIEW-claude-git0a.md SHA256
# 7ee5ba1f3bfa6f41e28e2465e9a6f250c68973125a9fd393c663f93c9eadaa66.
# Exact ssh_absd live blob only; historical fixtures remain unchanged.
# Final capture apparatus live pins, steward 2026-11-14 13:30 disposition.
# Source reviews: capture-race-apparatus-review-20261114 r2/r3/witness,
# projection-helper-review-20261114 r2 (cf69134b + 931a9bd8).
# Native recovery01 terminated before this update; all original cases passed.
# Only current live blobs advance; historical fixture identities stay unchanged.
REVIEWED = {
    # C10 #14 controls-y ACCEPT-PIN-ADVANCE, native worker with isolated engine receipt.
    "scripts/run-storage-fence-matrix.sh": "dfa66fcd0e39939603c1ba30dd551472b3cf4689",
    "scripts/storage-fence-ghost.py": "068e9d3e34a6bcb252c4f741596ce8ecdf1b9575",
    # Served-only prompt-context repair: steward Claude git-0a, 2026-11-06 01:53Z.
    # outbox/20261106T0153Z-steward-oracle02-accept-01a1aa59.md
    # Patch SHA256 e38fba546a61f64969dc765f75a3b1b90851840d923febad7617dc0843c16aff.
    # Combined LOGD + oracle02 blob accepted by steward git-0a, 2026-11-06 01:57Z.
    # outbox/20261106T0157Z-steward-combined-blob02-accept-01a1aa64.md
    # Combined patch SHA256 a13acea45de63e8a1b2d682ec9e22e8f57ba9ea9ceb0ae4152d20c46fe99c90c.
    # Re-pin 2026-11-12 (served-ram-probe): the 128M ram_below_minimum probe image uses the
    # release feature set (sshd_iso(release=True)); 128M, marker and checks unchanged.
    # Independent review: archived-runs/served-ram-probe-20261112/REPIN-REVIEW.md
    # C9 deck2 re-pin (harness oracle/transport fixes 4ffeca879, 23eb56d5a, bc883f95a): independent review
    # Archived C9 review of 2026-12-16 (ACCEPT).
    "scripts/served-matrix.py": "fd681a42d4119cf8d815f51f991597c886262004",
    # Exact eight-mount oracle accepted by steward Claude git-0a, 2026-11-06 03:06Z.
    # outbox/20261106T0306Z-steward-mount-oracle-accept-01a1aa64.md
    # Acceptance record SHA256 eb847dee6010c10f19c874753ee701e5d7a2877ebe87150c860107478d5497ba.
    # #176 TMPDIR matrix successor: steward Claude git-0a, 2026-11-07 10:05Z.
    # Exact five-line addition; no frozen fixture or storage oracle changes.
    # Content SHA256 8edc09925cad6a7f2c735fb287cb93e5929ebd3b4d47278f415cf062c46b7d1e.
    # Scope and disposition: docs/STORAGE-FENCE-FROZEN-TMPDIR.md.
    # #197 optional cc manual selection: steward-requested exact successor,
    # 2026-11-08 03:53Z; no session/storage oracle or frozen fixture changes.
    # Content SHA256 723ab36bb6ed59d7a486c4004c82f8073b8bc1398e04abe132e2525b3d81a964.
    # Scope and disposition: docs/STORAGE-FENCE-FROZEN-NATIVE-C-MANUAL.md.
    # Re-pin 2026-11-10 (smoke-logs): EXTRA_COMMANDS gains "logs" so the served image installs /bin/logs.
    # Independent review: archived-runs/smoke-logs-20261110/REPIN-REVIEW.md
    # Re-pin 2026-11-12 (instrument-repair), the same blob check-storage-fence-frozen.py
    # pins: the live PTY oracle's managed /etc entries and banner, sftp coverage, and the
    # mode-0 pause after ^C. Review: archived-runs/instrument-repair-20261112/RESULT.md
    # Exact sleeping-command handshake successor, Astra ACCEPT 2026-11-15.
    # merge60-platform-apparatus-20261115/review-r1/VERDICT.md SHA256
    # c8f8ce9e80f45beb75e5188dd5030b3825109fab5a32152c663ef7915453f786.
    # Candidate common controlled-foreground contract, steward0240 admission.
    # Exact source and both pins submitted together for independent freeze review:
    # archived-runs/ssh-observer-contract-20261115 (acceptance pending).
    # Steward1500 entropy-record reconstruction successor; candidate review.
    # docs/STORAGE-FENCE-FROZEN-ENTROPY-JOIN.md.
    # #231 diag-231-20261116: AbsdTarget.fault_report only (sshd reports a session
    # child's fault, exit-status 128). Oracle change; independent review pending.
    # rdrand-oracle-20261119: no-RDRAND control judged by kernel-attributed
    # records (docs/STORAGE-FENCE-FROZEN-ENTROPY-ORACLE.md). Independent review pending.
    # guest-wait-lines-20261121 (diag-231): live_images reads complete lines only; steward-approved re-pin
    # (outbox 20261121T0450-diag-231-guest-wait-decisions.md), with check-storage-fence-frozen.py.
    # 2026-11-20: profile session slot count for accounted userland storage;
    # legacy default remains FILE_SERVER_SLOTS. Native r2 transcript control.
    # merge74 composition: both changes above compose into blob 3b865656.
    # 2026-11-25 #263 merge75 composition: add only private_https_fetch manual
    # filtering to that exact base; exclude 61ec4b89's later shell-history
    # fixtures. Source delta and both pins submitted for independent r3 review.
    # merge76 composition: #263 blob 7bd572b7 plus the #262 shell changes.
    # merge76 review fix: the ambiguous-Tab step uses printenv and pwd, and
    # EXTRA_COMMANDS drops diff and dirname, which commands/ never holds.
    # Only pty_shell_steps and that list change. Independent review pending.
    # final-defects-20261127: the Ctrl-U step after mid-line completion expects
    # the suffix redrawn before the erases, as tty.rs has moved the cursor since
    # 63e88118. Only that pty_shell_steps entry changes. Independent review pending.
    # The unquoted-Tab echo step expects an empty line: Tab only separates words.
    # The continuation prompt step expects sshd's paste-on sequence before "> ".
    # The ^C step under cat expects the foreground-cancel handshake of interrupt().
    # net-slice2a-20261127: the PTY oracle's managed /etc listing gains
    # net-access.conf, the stored interactive default of a machine whose image
    # brings no policy. Only that pty_shell_steps entry and its comment change,
    # composed onto the post-Preview 3 batch (blob bf13386a plus that entry).
    # Independent review: ACCEPT. The entry: archived slice 2a review
    # (VERDICT.md item 5, VERDICT-R3.md). The composed pin:
    # archived REVIEW-DELTA-ede084b1.md section 2.
    # Re-pin 2026-11-29 (opus-accounted-default-20261129, owner GO accounted default): served-matrix.py
    # follows the policy-selected FSD profile (file-server start record; accounted session end is the
    # kernel end intent, sent=0); ssh_absd.py derives the storage slots= expectation from the boot's
    # profile. Whole-file pins; independent review pending with that lane.
    # access-261 (W4 compose 2026-12-04): EXTRA_COMMANDS also installs /bin/access,
    # added to the blob above; nothing else changes. Review with the W4 composition.
    # #250 boot recovery projection, paired with check-storage-fence-frozen.py.
    # W4 rebase 2026-12-05: access-261 plus the fsd-recovery OWNER_SAMPLES entry.
    # C9 trial composition: shell2 R4 (3cffe428, #332 argument completion) and
    # SSH optionality (5f74ef73) plus deck2 completion checks (60055bbb3).
    # NEEDS-REVIEW: composed pin, not reviewed as a blob.
    # C9 deck2 re-pin (harness oracle/transport fixes 4ffeca879, 23eb56d5a, bc883f95a): independent review
    # Archived C9 review of 2026-12-16 (ACCEPT).
    # C16 service staging: expect the three read-only program mounts; native services-8.
    "scripts/ssh_absd.py": "0a7824f527cd1ccecb71f9c841a803e068640c3f",
    # C12-C17 composition: exact operator sizing, shutdown and regression sources.
    "scripts/served_ram.py": "1e94dd474bb2043f4a996922fd0b8407e9a77394",
    "scripts/link-matrix.py": "24470f61586ff5d72c5110a06f34de50d81edc85",
    "scripts/test_link_matrix.py": "9b18d55a07abba1ceedd7ad8623e6351528fda0e",
}
RUN, GHOST, SERVED, SSH = (
    "scripts/run-storage-fence-matrix.sh",
    "scripts/storage-fence-ghost.py",
    "scripts/served-matrix.py",
    "scripts/ssh_absd.py",
)
BASE_FIXTURES = {
    RUN: "06d40ee48a3f72d91f0fac9bef46dad2d57b6bfe",
    GHOST: "7c8ee0bba0172e585d724bece5e526d6f45eed73",
    SERVED: "3c694f36280bdac0ebfc102c1ff2048cbf26ea31",
    SSH: "8d970eb1283b6c6e2c642a88b9b1d5d24e5c0c37",
    "scripts/served_ram.py": "4cf2eaf44e54612517aef52ccb9acabbe8be5000",
    "scripts/link-matrix.py": "adaee7a6f5de2d8800713fa423b83af08520226c",
    "scripts/test_link_matrix.py": "d8a33d1ce0bf043162c3d00c0a574f194cea3ae9",
}


class FrozenSources(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="absd-frozen-controls-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.tree = Path(cls.temporary.name) / "source"
        # Other historical rules compare equal sources. Only the reviewed
        # exceptions differ from this fixture base, which is not 0414342f.
        shutil.copytree(ROOT / "scripts", cls.tree / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
        subprocess.run(["git", "init", "--quiet", str(cls.tree)], check=True)
        cls.reviewed, cls.base_sources = {}, {}
        for path, blob in REVIEWED.items():
            body = (ROOT / path).read_bytes()
            fixture = ROOT / "scripts/fixtures/storage-fence-frozen" / Path(path).name
            old = (fixture.read_bytes() if fixture.is_file() else
                   subprocess.check_output(["git", "-C", str(ROOT), "show", f"0414342f:{path}"]))
            for data, pinned in ((body, blob), (old, BASE_FIXTURES[path])):
                actual = subprocess.check_output(["git", "-C", str(cls.tree), "hash-object", "--stdin"],
                                                 input=data).decode().strip()
                if actual != pinned:
                    raise AssertionError(f"{path}: test fixture blob {actual} is not {pinned}")
            cls.reviewed[path] = body
            cls.base_sources[path] = old
            (cls.tree / path).write_bytes(old)
        subprocess.run(["git", "-C", str(cls.tree), "add", "scripts"], check=True)
        subprocess.run(["git", "-C", str(cls.tree), "-c", "user.name=Fixture",
                        "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                        "-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "Frozen checker fixture base"],
                       check=True)
        cls.base = subprocess.check_output(["git", "-C", str(cls.tree), "rev-parse", "HEAD"], text=True).strip()
        for path, body in cls.reviewed.items():
            (cls.tree / path).write_bytes(body)

    def checker(self):
        return subprocess.run([sys.executable, "-B", "-I", str(self.tree / CHECKER), "--base", self.base],
                              cwd=self.tree, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                              capture_output=True, text=True, timeout=30)

    def replaced(self, path, before, after):
        body = self.reviewed[path]
        self.assertEqual(body.count(before), 1, "mutation must replace exactly one reviewed location")
        return body.replace(before, after, 1)

    def refuses(self, path, body):
        target = self.tree / path
        try:
            if body is None:
                target.unlink()
            else:
                target.write_bytes(body)
            result = self.checker()
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("STORAGE FENCE FROZEN FAILED", result.stderr)
            self.assertIn(path, result.stderr)
            self.assertNotIn("STORAGE FENCE FROZEN OK", result.stdout)
        finally:
            target.write_bytes(self.reviewed[path])

    def test_exact_reviewed_sources_pass(self):
        result = self.checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"STORAGE FENCE FROZEN OK files=20 base={self.base}", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_omitted_work_guard_refuses(self):
        self.refuses(RUN, self.replaced(RUN, b'absd_work_dir "$work" "$root/.fence-work/run"\n', b""))

    def test_omitted_work_marker_trap_refuses(self):
        self.refuses(RUN, self.replaced(RUN, b'trap \'absd_mark_work "$work"\' EXIT\n', b""))

    def test_guard_after_deletion_refuses(self):
        guard = b'absd_work_dir "$work" "$root/.fence-work/run"\n'
        body = self.replaced(RUN, guard, b"")
        deletion = b'rm -rf "${work:?}"\n'
        self.assertEqual(body.count(deletion), 1)
        self.refuses(RUN, body.replace(deletion, deletion + guard, 1))

    def test_original_return_without_session_authority_fixture_refuses(self):
        self.refuses(SERVED, self.replaced(
            SERVED,
            b'        return super().files(authorized) + [("/ssh/matrix-echo", (self.root / "commands" / "echo").read_bytes())]\n',
            b'        return super().files(authorized)\n'))

    def test_omitted_loader_assertion_refuses(self):
        assertion = (
            b'        self.check("a file that is no program is refused by the loader, read with the session\'s authority",\n'
            b'                   rc == 126 and out == b"" and err.startswith(b"absd-sh: /home/operator/not-a-program: cannot run: "),\n'
            b'                   f"rc={rc} {out!r} {err!r}")\n')
        self.refuses(SERVED, self.replaced(SERVED, assertion, b""))

    def test_duplicate_socket_creation_refuses(self):
        line = b"    sockets.mkdir(mode=0o700)\n"
        self.refuses(GHOST, self.replaced(GHOST, line, line + line))

    def test_socket_creation_before_path_bound_check_refuses(self):
        line = b"    sockets.mkdir(mode=0o700)\n"
        body = self.replaced(GHOST, line, b"")
        loop = b"    for path in (export, ctl):\n"
        self.assertEqual(body.count(loop), 1)
        self.refuses(GHOST, body.replace(loop, line + loop, 1))

    def test_early_success_marker_refuses(self):
        marker = b'        self.mark("DIRECT PATH OK")\n'
        body = self.replaced(SERVED, marker, b"")
        first = b'        rc, out, err = self.ssh("/ssh/matrix-echo read with sshd authority")\n'
        self.assertEqual(body.count(first), 1)
        self.refuses(SERVED, body.replace(first, marker + first, 1))

    def test_one_character_mutations_refuse(self):
        for path, before, after in (
                (RUN, b'absd_work_dir "$work"', b'absd_work_dir "$worl"'),
                (GHOST, b"sockets.mkdir(mode=0o700)", b"sockets.mkdir(mode=0o701)"),
                (SERVED, b'self.mark("DIRECT PATH OK")', b'self.mark("DIRECT PATH NO")'),
                (SSH, b'if storage_fence_state.parse(state) != "clean":',
                 b'if storage_fence_state.parse(state) == "clean":')):
            with self.subTest(path=path):
                self.refuses(path, self.replaced(path, before, after))

    def test_unlisted_additions_refuse(self):
        for path in REVIEWED:
            with self.subTest(path=path):
                self.refuses(path, self.reviewed[path] + b"\n# unlisted addition\n")

    def test_missing_sources_refuse(self):
        for path in REVIEWED:
            with self.subTest(path=path):
                self.refuses(path, None)

    def test_old_base_sources_are_not_current_positive_controls(self):
        for path in REVIEWED:
            with self.subTest(path=path):
                self.refuses(path, self.base_sources[path])


if __name__ == "__main__":
    unittest.main()
