#!/usr/bin/env python3
"""The committed Picolibc member table of the native C share
(provenance/native-c-picolibc-members.tsv) and its check: the shipped
archives' member set, names and bytes must match it, every label it names
must be decided, and scripts/native_c.py refuses a share that differs.
The table's member-to-source correspondence is by name only; these tests do
not (and the check cannot) show that members were compiled from the listed
sources.

Optional argument (or ABSD_NATIVE_C_TOOLCHAIN): the pinned materials directory, to check the real share."""
import hashlib
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import native_c  # noqa: E402
import native_c_members as members  # noqa: E402

MATERIALS = sys.argv.pop(1) if len(sys.argv) > 1 else os.environ.get("ABSD_NATIVE_C_TOOLCHAIN")


def ar(entries):
    names = b"".join(n.encode() + b"/\n" for n, _ in entries if len(n) > 15)
    out = [b"!<arch>\n"]
    if names:
        out.append(b"//".ljust(48) + str(len(names)).encode().ljust(10) + b"`\n" + names + (b"\n" if len(names) & 1 else b""))
    offset = 0
    for name, body in entries:
        if len(name) > 15:
            field, offset = f"/{offset}".encode(), offset + len(name) + 2
        else:
            field = name.encode() + b"/"
        out.append(field.ljust(16) + b"0".ljust(12) + b"0".ljust(6) * 2 + b"644".ljust(8)
                   + str(len(body)).encode().ljust(10) + b"`\n" + body + (b"\n" if len(body) & 1 else b""))
    return b"".join(out)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Check(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "provenance").mkdir()
        (self.root / members.LABELS).write_text(
            "# labels\nLABEL\tTEXT_SHA256\tQUOTED_SHA256\tSPDX\tSTATUS\tSCOPE\tCONDITIONS\tDECISION\n"
            "BSD3-1\tx\tx\tBSD-3-Clause\tmapped-2026-10-29\thost-sdk, native-c-toolchain\tc\tOwner\n"
            "MIT-1\tx\tx\tMIT\taccepted-2026-11-12\tnative-c-toolchain\tc\tOwner\n"
            "Undecided-1\tx\tx\tLicenseRef-x\tpending\tnative-c-toolchain\tc\t\n"
            "Pending-1\tx\tx\tLicenseRef-p\tpending\tnative-c-toolchain\tc\tOwner: pending ruling\n"
            "Dropped-1\tx\tx\tLicenseRef-d\tnot-shipped\tnone\tc\tOwner 2026-11-12: dropped\n"
            "Elsewhere-1\tx\tx\tMIT\tapproved-2026-11-12\thost-sdk\tc\tOwner\n")
        self.libc = [("libc_string_strlen.c.o", b"strlen"), ("memcpy.c.o", b"memcpy!")]
        self.libm = [("empty.c.o", b"")]
        self.write_table(self.libc, self.libm)

    def tearDown(self):
        self.tmp.cleanup()

    def write_table(self, libc, libm, labels="BSD3-1,MIT-1"):
        rows = [(a, n, sha(b), f"src/{n}.c", "0" * 64, "BSD3-1", labels, "2", "0" * 64)
                for a, entries in (("libc.a", libc), ("libm.a", libm)) for n, b in entries]
        (self.root / members.TABLE).write_text(members.HEADER + "\t".join(members.COLUMNS) + "\n"
                                               + "".join("\t".join(r) + "\n" for r in rows))

    def archives(self, libc=None, libm=None):
        return {"libc.a": ar(self.libc if libc is None else libc), "libm.a": ar(self.libm if libm is None else libm)}

    def test_matching_archives_pass(self):
        self.assertEqual(members.check(self.root, self.archives()), 3)

    def test_an_extra_member_fails(self):
        with self.assertRaisesRegex(members.Mismatch, r"libc.a\(extra.o\) is shipped but not in"):
            members.check(self.root, self.archives(libc=self.libc + [("extra.o", b"x")]))

    def test_a_missing_member_fails(self):
        with self.assertRaisesRegex(members.Mismatch, r"libc.a\(memcpy.c.o\) is in .* but not shipped"):
            members.check(self.root, self.archives(libc=self.libc[:1]))

    def test_changed_member_bytes_fail(self):
        with self.assertRaisesRegex(members.Mismatch, r"libc.a\(memcpy.c.o\) bytes differ"):
            members.check(self.root, self.archives(libc=[self.libc[0], ("memcpy.c.o", b"other")]))

    def test_a_renamed_member_fails(self):
        with self.assertRaisesRegex(members.Mismatch, "2 difference"):
            members.check(self.root, self.archives(libc=[self.libc[0], ("memcpy2.c.o", b"memcpy!")]))

    def test_an_undecided_label_fails(self):
        self.write_table(self.libc, self.libm, labels="BSD3-1,Undecided-1")
        with self.assertRaisesRegex(members.Mismatch, "label Undecided-1 has no decided row"):
            members.check(self.root, self.archives())

    def test_pending_not_shipped_and_out_of_scope_labels_fail(self):
        for label in ("Pending-1", "Dropped-1", "Elsewhere-1"):
            self.write_table(self.libc, self.libm, labels=f"BSD3-1,{label}")
            with self.assertRaisesRegex(members.Mismatch, f"label {label} has no decided row"):
                members.check(self.root, self.archives())

    def test_a_status_merely_prefixed_like_a_decision_fails(self):
        path = self.root / members.LABELS
        path.write_text(path.read_text() + "Odd-1\tx\tx\tMIT\taccepted-pending\tnative-c-toolchain\tc\tOwner\n")
        self.write_table(self.libc, self.libm, labels="BSD3-1,Odd-1")
        with self.assertRaisesRegex(members.Mismatch, "label Odd-1 has no decided row"):
            members.check(self.root, self.archives())

    def test_a_label_with_two_rows_fails(self):
        path = self.root / members.LABELS
        path.write_text(path.read_text() + "BSD3-1\tx\tx\tBSD-3-Clause\tpending\tnative-c-toolchain\tc\t\n")
        with self.assertRaisesRegex(members.Mismatch, "label BSD3-1 has more than one row"):
            members.check(self.root, self.archives())

    def test_the_real_label_table_decides_no_pending_or_not_shipped_label(self):
        decided = members.decided_labels(ROOT)
        self.assertNotIn("Other-20", decided)  # rand48, not shipped
        self.assertEqual(len(decided), 46)

    def test_a_missing_archive_fails(self):
        with self.assertRaisesRegex(members.Mismatch, "libm.a is not shipped"):
            members.check(self.root, {"libc.a": ar(self.libc)})

    def test_table_header_states_the_limits_of_the_correspondence(self):
        text = " ".join((ROOT / members.TABLE).read_text().split())
        self.assertIn("by member name", text)
        self.assertIn("not verified byte-level source provenance", text)
        self.assertNotIn("provenance verified", text.replace("not verified byte-level source provenance", ""))


@unittest.skipUnless(MATERIALS, "pass the pinned materials directory to check the real share")
class RealShare(unittest.TestCase):
    def test_the_pinned_share_matches_the_committed_table(self):
        archives = members.share_archives((pathlib.Path(MATERIALS) / "guest/share.tar").read_bytes())
        self.assertEqual(members.check(ROOT, archives), 1034)
        self.assertEqual(len(members.read_table()), 1034)

    def test_native_c_refuses_a_share_that_differs_from_the_table(self):
        installed = dict(native_c.files(ROOT, MATERIALS))
        self.assertIn("/share/absd-clang/lib/libc.a", installed)
        with tempfile.TemporaryDirectory() as directory:
            fake = pathlib.Path(directory)
            shutil.copytree(ROOT / "provenance", fake / "provenance")
            table = (fake / members.TABLE).read_text().splitlines(keepends=True)
            body = [l for l in table if l.startswith("libc.a\t")]
            (fake / members.TABLE).write_text("".join(l for l in table if l != body[0]))
            real_check = members.check
            with mock.patch.object(native_c, "_members_module", lambda: mock.Mock(
                    check=lambda root, archives: real_check(fake, archives), Mismatch=members.Mismatch,
                    PREFIX=members.PREFIX, ARCHIVES=members.ARCHIVES, TABLE=members.TABLE)), \
                    self.assertRaisesRegex(native_c.Refused, "is shipped but not in"):
                native_c.files(ROOT, MATERIALS)


if __name__ == "__main__":
    unittest.main()
