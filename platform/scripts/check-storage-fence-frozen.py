#!/usr/bin/env python3
"""Check the frozen-harness source boundary of ACCEPTANCE-v5 (absd-coord #63).

The guest helper, the reviewed #94/#119 files and the SSH helper have exact
whole-file Git blob pins. Their old base versions are not current admissible sources.
Other files retain their historical per-line diff allowances against the base;
those allowances do not establish exact patch structure or runtime consumption.

  python3 -I scripts/check-storage-fence-frozen.py [--base 0414342f]

Prints `STORAGE FENCE FROZEN OK files=<n>` and exits 0, or names pinned
source mismatches and lines outside historical allowances and exits 1.
"""

import argparse
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = "0414342f"
# Re-pin 2026-11-13 (merge54 survival-diag): sshd's no_server refusal accepts status -5 or -32,
# the two outcomes of its VERSION write racing the refused file server's exit; every other
# check unchanged. Review: archived-runs/merge54-20261112/survival-diag/RESULT.md
GUEST_BLOB = "b6d35076d0b60ceae0e11264d1ed0b95ae487921"
# Current reviewed sources: whole-file identity preserves required lines,
# occurrence counts, order and context. Base versions lack required controls.
# Steward Claude git-0a, 2026-11-05 21:58Z: accepted logging build arguments
# LOGD_ELF and LOGD_FAULT=0 in ServedTarget.iso and AbsdTarget.iso.
# Exact whole-file disposition, including the preceding SFTP comment review:
# archived-runs/integration-steward-20261011/outbox/
# 20261105T2158Z-steward-frozen-pins-codex-01a1aa64.md
# SHA256 b8b2a16241434f4cdc513b79d5eae805e525f40bad08b9cde8fb1a0c5f325ac2.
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
REVIEWED_BLOBS = {
    # Oracle-classes isolated-interpreter successors (61dccd2e): independent
    # Claude Opus review ACCEPT, steward Claude git-0a, 2026-11-10.
    # merge34-206/frozen-review/VERDICT.md SHA256 7b73f30adcb08b15941f3f6a2187c1d6126193c135af8186cae52cac43999f43.
    # Mechanical only: python3 -I; own-directory sys.path for -I; one assert
    # converted to _oracle_require with an AST-identical condition.
    "scripts/run-storage-fence-matrix.sh": "7fbe9b8a9658435fb09a5b22c3a51cdad1a55c3c",
    "scripts/storage-fence-matrix.py": "2887ea421e70d8322818de8bfa6eb0d121be6191",
    "scripts/storage-fence-updates.py": "3718ef610d5158701d9d724cf9cc44100a348fd8",
    # Re-pin 2026-11-12 (instrument-repair): boot_parts reads each boot's serial through
    # console_join.rejoin, so FSD records split by init's console arbiter (K e8adedc) are read
    # whole; no fault plan, oracle or check changes. Review: archived-runs/instrument-repair-20261112/RESULT.md
    # Steward1205-authorized shared CAPACITY reader successor; newest sample
    # refusal is fail-closed. docs/STORAGE-FENCE-FROZEN-CAPACITY-READER.md.
    # Live-observer PID binding successor; historical fixtures unchanged.
    # See docs/STORAGE-FENCE-FROZEN-ACTIVE-SESSION.md.
    # Re-pin 2026-11-29 (opus-accounted-default-20261129): the active-session oracle accepts the accounted
    # exec child (spawn_right=true fs_mode=accounted) beside the legacy one, and the accounted tree ending with
    # its constructor (census: init alone) as settlement evidence, each accepted only when the boot selected
    # the accounted profile (review R1, re-pinned again). Review pending with that lane.
    # Re-pin 2026-11-29 (opus-accounted-288-20261129, review F1): the sleep-child record must carry
    # spawn_source=kernel, so spawn_right is the kernel's own may_spawn on this served boot; that
    # narrows what passes. No other change.
    "scripts/survival-recovery.py": "0306d7045af78e49d034a5b34c495b281640e334",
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
    "scripts/served-matrix.py": "446c2a8bbb5afc4d91eb643e8b38d908e6ccd766",
    # Same PTY oracle review; the earlier SFTP disposition stays historical.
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
    # Re-pin 2026-11-12 (instrument-repair): the live PTY oracle lists the four /etc entries of
    # managed configuration (69addb46) and checks the login banner (e431270b) exactly; no
    # storage oracle or frozen fixture changes. Review: archived-runs/instrument-repair-20261112/RESULT.md
    # Then sftp coverage: the SSH matrix alone sets AbsdTarget.sftp, which installs fff019a1's
    # /bin/absd-sftp (dropped by merge 422a9100); other targets' images are unchanged.
    # Then the ^C step: the mode-0 pause after cancellation (5a2794a7) shows ESC[?2004l first.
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
    # guest-wait-lines-20261121 (diag-231): AbsdTarget.live_images reads only complete serial lines; a
    # half-written "USER EXIT pid=12" read as pid=1 ended a live pid 1 and could satisfy an all_images() wait
    # early. Re-pin approved by the steward (outbox 20261121T0450-diag-231-guest-wait-decisions.md); oracle
    # change, independent review pending. Regression: scripts/test-guest-wait-lines.py.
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
    # #250 boot recovery projection (628066c8): OWNER_SAMPLES adds only
    # /var/log/fsd-recovery as a 160-byte writable file. Snapshot comparisons
    # retain its presence and shape while allowing its boot-specific bytes and serial.
    # W4 rebase 2026-12-05: the blob is access-261 (4e787796) plus that one
    # OWNER_SAMPLES entry (host-fix 1f6cf4e1 plus access); review with the rebase.
    "scripts/ssh_absd.py": "d8ada4b0a5f18efa964b645b57b9bd031148f5ea",
}
UNSUPPORTED = 'AUTOMATIC WRITABLE RECOVERY UNSUPPORTED (owner 2026-10-19; #63: operator act only)'

# File -> list of regexes; every added or removed line of its diff must
# match one of them (an empty list: no change at all).
FROZEN = {
    "scripts/storage_fence_guest.py": [
        # The merge54 no_server re-pin (GUEST_BLOB): exactly these lines.
        r"^\+# sshd's VERSION write races the refused server's exit: -5 \(end of file after the write\) or -32 \(no reader\)\.$",
        r"^\+NO_SERVER_LINE = re\.compile\(r\"\(\?m\)\^FSD PROTOCOL REFUSED reason=no_server status=\(-5\|-32\)\$\"\)$",
        r"^-    if not re\.search\(rf\"\(\?m\)\^\{re\.escape\(NO_SERVER\)\}\$\", worker\):$",
        r"^\+    if not NO_SERVER_LINE\.search\(worker\):$",
    ],
    "scripts/core-fsd-recovery.py": [],
    "scripts/served_ram.py": [],
    "scripts/absd_fs.py": [],
    "scripts/storage_fence_host.py": [],
    "scripts/e1000_rx.py": [],
    "scripts/storage-fence-upgrade.py": [],
    "scripts/storage_fence_upgrade.py": [
        # (1) entries gains the slot; (2) content comparison widened;
        # (3) namespace comparison widened; (4) the source refusal names the slot.
        r"^[-+]\s+entries = \[\(guard\.PATH, guard\.encode\('clean'\)\)(, \(guard\.RESUME_PATH, guard\.encode_resume\('none'\)\))?\]$",
        r"^[-+]\s+if found_tree != dict\(tree, \*\*\{guard\.PATH: guard\.encode\('clean'\)(, guard\.RESUME_PATH: guard\.encode_resume\('none'\))?\}\):$",
        r"^[-+]\s+if set\(found_namespace\) != set\(old_namespace\) \| \{guard\.PATH(, guard\.RESUME_PATH)?\}:$",
        r"^[-+]\s+if guard\.PATH in tree( or guard\.RESUME_PATH in tree)?:$",
        r"^[-+]\s+raise ValueError\('clean evidence: guard (already exists|or resume slot already exists); conversion never resets it'\)$",
        r"^[-+]\s+if guard\.PATH in old_namespace or any\(p == '/var/state\.new' or p\.startswith\('/var/state\.new/'\)$",
        r"^[-+]\s+for p in old_namespace\):$",
        r"^[-+]\s+if \(guard\.PATH in old_namespace or guard\.RESUME_PATH in old_namespace$",
        r"^[-+]\s+or any\(p == '/var/state\.new' or p\.startswith\('/var/state\.new/'\) for p in old_namespace\)\):$",
        r"^[-+]\s+raise ValueError\('clean evidence: existing guard(, resume slot)? or incomplete recovery staging'\)$",
    ],
    "scripts/link-matrix.py": [
        r"^-UNSUPPORTED = fence_guest\.UNSUPPORTED$",
        r"^\+UNSUPPORTED = \"" + re.escape(UNSUPPORTED) + r"\"$",
        # guest-wait-lines-20261121 (diag-231): the SSH NET / TX polls read only complete worker lines
        # (link_errors=/no_carrier= read early from a half-written line). Steward-approved re-pin, outbox
        # 20261121T0450-diag-231-guest-wait-decisions.md; oracle change, independent review pending.
        r"^\+" + re.escape('    @staticmethod') + r"$",
        r"^\+" + re.escape('    def complete(text):') + r"$",
        r"^\+" + re.escape('        """Only complete lines: `$` under (?m) also matches at the end of a half-written line."""') + r"$",
        r"^\+" + re.escape('        return text[:text.rfind("\\n") + 1]') + r"$",
        r"^\+" + re.escape('') + r"$",
        r"^\+" + re.escape('        lines = self.until(f"SSH NET line {count}", lambda: (l := NET.findall(self.complete(self.part()[1])))[count - 1:] and l)') + r"$",
        r"^\+" + re.escape('        lines = self.until(f"SSH NET TX line {count}", lambda: (l := TX.findall(self.complete(self.part()[1])))[count - 1:] and l,') + r"$",
        r"^-" + re.escape('        lines = self.until(f"SSH NET line {count}", lambda: (l := NET.findall(self.part()[1]))[count - 1:] and l)') + r"$",
        r"^-" + re.escape('        lines = self.until(f"SSH NET TX line {count}", lambda: (l := TX.findall(self.part()[1]))[count - 1:] and l,') + r"$",
    ],
    "scripts/health-json-native.py": [
        r"^-follow-on cases\) are observed; WRITABLE RECOVERY UNSUPPORTED is inherited\.$",
        r"^\+follow-on cases\) are observed; AUTOMATIC WRITABLE RECOVERY UNSUPPORTED \(the$",
        r"^\+operator act of absd-coord #63 is the only writable recovery\) is inherited\.$",
    ],
    "scripts/test_survival_fence.py": [
        r"^[-+]\s+self\.assertTrue\(line\.startswith\(\".*WRITABLE RECOVERY UNSUPPORTED.* case=sshd:fault-loop\"\)\)$",
        r"^[-+]\s+lines = text\.split\(\".*WRITABLE RECOVERY UNSUPPORTED.*\"\)$",
    ],
    "scripts/test_link_matrix.py": [
        r"^[-+]\s+self\.assertIn\(\".*WRITABLE RECOVERY UNSUPPORTED.* case=disabled-nic-budget\", unsupported\[0\]\)$",
    ],
}
# Files allowed to change freely under the rule (listed for the record).
OPEN = ("scripts/storage_fence_state.py", "scripts/model-storage-fence.py")


def diff_lines(base, path):
    text = subprocess.run(["git", "-C", str(ROOT), "diff", base, "--", path], check=True, capture_output=True,
                          text=True).stdout
    return [line for line in text.splitlines()
            if (line.startswith("+") or line.startswith("-")) and not line.startswith(("+++", "---"))]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default=BASE)
    args = parser.parse_args(argv)
    problems = []
    blob = subprocess.run(["git", "-C", str(ROOT), "hash-object", "scripts/storage_fence_guest.py"], check=True,
                          capture_output=True, text=True).stdout.strip()
    if blob != GUEST_BLOB:
        problems.append(f"scripts/storage_fence_guest.py: blob {blob} is not the pinned {GUEST_BLOB}")
    for path, pinned in REVIEWED_BLOBS.items():
        result = subprocess.run(["git", "-C", str(ROOT), "hash-object", "--no-filters", path],
                                capture_output=True, text=True)
        if result.returncode != 0:
            problems.append(f"{path}: cannot hash pinned source")
        elif result.stdout.strip() != pinned:
            problems.append(f"{path}: blob {result.stdout.strip()} is not the pinned {pinned}")
    adversarial = diff_lines(args.base, "qual/adversarial")
    if adversarial:
        problems.append(f"qual/adversarial: {len(adversarial)} changed lines")
    for path, allowed in FROZEN.items():
        for line in diff_lines(args.base, path):
            if not any(re.match(pattern, line) for pattern in allowed):
                problems.append(f"{path}: {line}")
    if problems:
        print("STORAGE FENCE FROZEN FAILED", file=sys.stderr)
        for problem in problems:
            print("  " + problem, file=sys.stderr)
        return 1
    print(f"STORAGE FENCE FROZEN OK files={len(FROZEN) + len(REVIEWED_BLOBS) + 1} base={args.base}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
