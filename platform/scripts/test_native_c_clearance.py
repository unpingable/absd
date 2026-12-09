#!/usr/bin/env python3
"""The #121 clearance verdict of scripts/native-c-image-audit.py (owner
decision 2026-12-03): CONDITIONS MET only when every N1-N6 check ran on an
image tree and passed; the policy records the same condition."""
import contextlib
import importlib.util
import io
import os
import pathlib
import sys
import tomllib
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("audit", ROOT / "scripts/native-c-image-audit.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class Clearance(unittest.TestCase):
    def all_pass(self):
        return {c: True for c in audit.CLEARANCE_CHECKS}

    def test_every_check_passing_on_an_image_meets_the_conditions(self):
        verdict = audit.clearance(self.all_pass(), ("ab" * 32, "r1"))
        self.assertTrue(verdict.startswith("#121 CLEARANCE: CONDITIONS MET"), verdict)
        self.assertIn(f"image sha256 {'ab' * 32}, release r1", verdict)
        self.assertIn("first native image built after the userland/PORTS.tsv repin", verdict)

    def test_without_an_image_tree_the_conditions_are_not_met(self):
        results = self.all_pass()
        del results["N1"], results["N1b"]
        self.assertEqual(audit.clearance(results), "#121 CLEARANCE: NOT MET (not run N1,N1b)")

    def test_without_an_image_identity_the_conditions_are_not_met(self):
        self.assertEqual(audit.clearance(self.all_pass()), "#121 CLEARANCE: NOT MET (not run image identity)")

    def test_any_failed_check_is_not_met(self):
        for check in audit.CLEARANCE_CHECKS:
            results = self.all_pass()
            results[check] = False
            self.assertEqual(audit.clearance(results, ("ab" * 32, "r1")), f"#121 CLEARANCE: NOT MET (failed {check})")

    def test_the_selected_release_is_audited_never_a_merge(self):
        tree = {"/releases/r1/bin/cc": b"cc", "/releases/r1/share/absd-clang/x": b"x", "/etc/motd": b"m",
                "/absd/selected": b"r1\n"}
        release, selected, outside = audit.image_release(tree)
        self.assertEqual((release, sorted(selected), outside), ("r1", ["/bin/cc", "/share/absd-clang/x"], []))
        two = dict(tree, **{"/releases/r2/bin/cc": b"other", "/releases/r2/share/absd-clang/y": b"y"})
        self.assertEqual(audit.image_release(two)[1], {"/bin/cc": audit.sha(b"cc"), "/share/absd-clang/x": audit.sha(b"x")})
        self.assertEqual(audit.image_release(two, "r1")[0], "r1")
        with self.assertRaisesRegex(ValueError, "release r2 is not the one the image boots"):
            audit.image_release(two, "r2")
        with self.assertRaisesRegex(ValueError, "names 'r3', which is not in the image"):
            audit.image_release(dict(two, **{"/absd/selected": b"r3\n"}))
        unselected = {k: v for k, v in two.items() if k != "/absd/selected"}
        with self.assertRaisesRegex(ValueError, "no /absd/selected"):
            audit.image_release(unselected)
        self.assertEqual(audit.image_release(dict(tree, **{"/share/absd-clang/z": b""}))[2], ["/share/absd-clang/z"])
        v2 = dict(two, **{"/absd/selected": b"absd-selected 2\nrelease=r1\nrequires-config=1\n"})
        self.assertEqual(audit.image_release(v2, "r1")[0], "r1")
        with self.assertRaisesRegex(ValueError, "not in the image"):
            audit.image_release(dict(two, **{"/absd/selected": b"absd-selected 2\nrelease=r3\nrequires-config=1\n"}))
        with self.assertRaisesRegex(ValueError, "malformed"):
            audit.image_release(dict(two, **{"/absd/selected": b"absd-selected 2\nrelease=r1\n"}))

    def test_main_uses_its_own_arguments(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(sys, "argv", ["x"] * 9):
            self.assertEqual(audit.main(["audit", "a", "b"]), 2)
            self.assertEqual(audit.main(["audit", "a", "b", "c", "d", "--release", "r1"]), 2)
            self.assertEqual(audit.main(["audit", "a", "b", "c", "d", "e", "--release"]), 2)

    def test_stdlib_h_is_pinned_by_its_bytes(self):
        self.assertRegex(audit.STDLIB_H_SHA256, "^[0-9a-f]{64}$")
        self.assertIn("sha(d) == STDLIB_H_SHA256", (ROOT / "scripts/native-c-image-audit.py").read_text())

    def test_the_clearance_covers_n1_to_n6(self):
        families = {c[:2] for c in audit.CLEARANCE_CHECKS}
        self.assertEqual(families, {"N1", "N2", "N3", "N4", "N5", "N6"})
        self.assertIn("N3c", audit.CLEARANCE_CHECKS)  # the member table check

    def test_the_audit_names_the_member_table_guarantee_honestly(self):
        text = (ROOT / "scripts/native-c-image-audit.py").read_text()
        self.assertIn("not byte-level source provenance", text)
        self.assertNotIn("provenance verified", text)

    def test_the_policy_records_the_conditional_clearance_and_the_hold_still_stands(self):
        policy = tomllib.loads((ROOT / "provenance/config.toml").read_text())["licence_policy"]
        held = [h for h in policy["held"] if h["name"] == "native-c-toolchain"]
        self.assertEqual(len(held), 1)
        self.assertIn("Owner 2026-12-03: conditional clearance authorized", held[0]["decision"])
        self.assertIn("#121 CLEARANCE: CONDITIONS MET", held[0]["decision"])
        self.assertIn("in force", held[0]["decision"])



def inputs():
    """ABSD_NATIVE_C_AUDIT_INPUTS: a file of key=value lines naming materials,
    picolibc (install), llvm (source) and crates (CRATE_SRC)."""
    spec = os.environ.get("ABSD_NATIVE_C_AUDIT_INPUTS")
    return dict(l.split("=", 1) for l in pathlib.Path(spec).read_text().split() if "=" in l) if spec else None


@unittest.skipUnless(inputs(), "ABSD_NATIVE_C_AUDIT_INPUTS not given")
class Main(unittest.TestCase):
    """Drives main on the real payload with a stand-in image tree."""

    def run_main(self, releases, release=None, drop_crates=False):
        given = inputs()
        sys.path.insert(0, str(ROOT / "scripts"))
        import native_c
        payload = native_c.files(ROOT, given["materials"])
        tree = {f"/releases/{r}{p}": d for r in releases for p, d in payload}
        tree["/absd/selected"] = (releases[0] + "\n").encode()
        audit.FAILS.clear(); audit.RESULTS.clear()
        out = io.StringIO()
        env = {"CRATE_SRC": "" if drop_crates else given["crates"]}
        with contextlib.redirect_stdout(out), mock.patch.dict(os.environ, env), \
                mock.patch.object(audit, "read_image", lambda plat, image: ("cd" * 32, tree)):
            code = audit.main(["audit", str(ROOT), given["materials"], given["picolibc"], given["llvm"], "IMAGE"]
                              + (["--release", release] if release else []))
        return code, out.getvalue()

    def test_one_release_meets_the_conditions_and_names_the_image(self):
        code, out = self.run_main(["r1"])
        self.assertEqual(code, 0, out)
        self.assertIn(f"#121 CLEARANCE: CONDITIONS MET (N1-N6 pass on image sha256 {'cd' * 32}, release r1", out)

    def test_a_release_the_image_does_not_boot_is_not_met(self):
        code, out = self.run_main(["r1", "r2"])
        self.assertEqual(code, 0, out)
        self.assertIn("release r1;", out)
        code, out = self.run_main(["r1", "r2"], release="r2")
        self.assertEqual(code, 1)
        self.assertIn("release r2 is not the one the image boots", out)
        self.assertIn("#121 CLEARANCE: NOT MET (failed N1, not run image identity)", out)

    def test_n1b_is_judged_on_the_tree_even_when_the_selection_is_malformed(self):
        given = inputs()
        sys.path.insert(0, str(ROOT / "scripts"))
        import native_c
        payload = native_c.files(ROOT, given["materials"])
        for stray, verdict in ((False, "CHECK PASS N1b"), (True, "CHECK FAIL N1b")):
            tree = {f"/releases/r1{p}": d for p, d in payload}
            tree["/absd/selected"] = b"absd-selected 2\nrelease=r1\n"
            if stray:
                tree["/share/absd-clang/stray"] = b"x"
            audit.FAILS.clear(); audit.RESULTS.clear()
            out = io.StringIO()
            with contextlib.redirect_stdout(out), mock.patch.dict(os.environ, {"CRATE_SRC": given["crates"]}), \
                    mock.patch.object(audit, "read_image", lambda plat, image: ("cd" * 32, tree)):
                code = audit.main(["audit", str(ROOT), given["materials"], given["picolibc"], given["llvm"], "IMAGE"])
            out = out.getvalue()
            self.assertEqual(code, 1, out)
            self.assertIn("CHECK FAIL N1 image /share/absd-clang + /bin/cc == expected payload /absd/selected is malformed", out)
            self.assertIn(verdict, out)
            if stray:
                self.assertIn("/share/absd-clang/stray", out)
            self.assertIn("#121 CLEARANCE: NOT MET (failed N1", out)

    def test_missing_crate_texts_fail_n4f(self):
        code, out = self.run_main(["r1"], drop_crates=True)
        self.assertEqual(code, 1)
        self.assertRegex(out, r"CHECK FAIL N4f .*no-upstream-copy=\[.+\]")
        self.assertIn("NOT MET (failed N4f)", out)


if __name__ == "__main__":
    unittest.main()
