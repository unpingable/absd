#!/usr/bin/env python3
"""Exercise the shipped ls, head and tail command paths on a host filesystem."""
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
RUSTC = ["rustc", "+1.95.0", "--edition=2024", "-D", "warnings",
         "--check-cfg", 'cfg(target_os, values("absd"))']
INPUT = b"one\ntwo\nthree\nfour\nfive\n"


class UtilityFlags(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory(prefix="absd-utility-flags-")
        cls.addClassCleanup(work.cleanup)
        cls.work = Path(work.name)
        # Use the production civil formatter without the rest of the filesystem server.
        civil = ROOT / "fsd/src/civil.rs"
        fsd = cls.work / "fsd.rs"
        fsd.write_text(f'extern crate alloc;\n#[path = "{civil}"]\npub mod civil;\n')
        subprocess.run(RUSTC + ["--crate-name", "absd_fsd", "--crate-type", "rlib",
                                fsd, "-o", cls.work / "libabsd_fsd.rlib"], check=True)
        for utility in ("ls", "head", "tail"):
            subprocess.run(RUSTC + [ROOT / f"src/bin/{utility}.rs",
                                    "--extern", f"absd_fsd={cls.work / 'libabsd_fsd.rlib'}",
                                    "-o", cls.work / utility], check=True)

        cls.fixture = cls.work / "fixture"
        cls.fixture.mkdir()
        (cls.fixture / "lines").write_bytes(INPUT)
        (cls.fixture / ".hidden").write_bytes(b"hidden\n")
        (cls.fixture / ".sub").mkdir()
        (cls.fixture / "-2").write_bytes(b"dash\n")
        (cls.fixture / "+2").write_bytes(b"plus\n")

    def run_cli(self, utility, args):
        return subprocess.run([self.work / utility, *args], cwd=self.fixture,
                              input=INPUT, capture_output=True, timeout=5)

    def check_slice(self, utility, cases):
        for args, status, stdout, diagnostic in cases:
            with self.subTest(args=args):
                result = self.run_cli(utility, args)
                self.assertEqual((result.returncode, result.stdout), (status, stdout), result.stderr)
                if diagnostic:
                    self.assertEqual(result.stderr.splitlines()[0], diagnostic)
                else:
                    self.assertEqual(result.stderr, b"")

    def test_head(self):
        self.check_slice("head", [
            (["-2", "lines"], 0, b"one\ntwo\n", b""),
            (["-0"], 0, b"", b""),
            (["-n2", "lines"], 0, b"one\ntwo\n", b""),
            (["-n", "2", "--", "-2"], 0, b"dash\n", b""),
            (["-c2", "-2", "-"], 0, b"one\ntwo\n", b""),
            (["-2", "-c", "2"], 0, b"on", b""),
            (["+2"], 0, b"plus\n", b""),
            (["-fn2", "lines"], 2, b"", b"head: unknown option -f"),
            (["-18446744073709551616", "lines"], 2, b"",
             b'head: invalid count "18446744073709551616"'),
        ])

    def test_tail(self):
        self.check_slice("tail", [
            (["-3", "lines"], 0, b"three\nfour\nfive\n", b""),
            (["+2", "lines"], 0, b"two\nthree\nfour\nfive\n", b""),
            (["+2"], 0, b"two\nthree\nfour\nfive\n", b""),
            (["-n+2", "lines"], 0, b"two\nthree\nfour\nfive\n", b""),
            (["-n", "+2", "lines"], 0, b"two\nthree\nfour\nfive\n", b""),
            (["-c2", "+2", "-"], 0, b"two\nthree\nfour\nfive\n", b""),
            (["+2", "-c", "2"], 0, b"e\n", b""),
            (["+0", "-"], 0, INPUT, b""),
            (["--", "+2"], 0, b"plus\n", b""),
            (["--", "-2"], 0, b"dash\n", b""),
            (["-fn2"], 2, b"", b"tail: -f requires exactly one named file"),
            (["-fn", "+2", "-"], 2, b"", b"tail: -f requires exactly one named file"),
            (["-fc2", ".sub"], 1, b"", b"tail: .sub: follow requires a regular file"),
            (["-fx"], 2, b"", b"tail: unknown option -x"),
            (["-fn"], 2, b"", b"tail: -n requires a count"),
            (["-fn--"], 2, b"", b'tail: invalid count "--"'),
            (["+18446744073709551616"], 2, b"",
             b'tail: invalid count "+18446744073709551616"'),
        ])

    def test_ls(self):
        visible = [b"+2", b"-2", b"lines"]
        almost_all = [b"+2", b"-2", b".hidden", b".sub/", b"lines"]
        all_names = [b"+2", b"-2", b"../", b"./", b".hidden", b".sub/", b"lines"]
        cases = [
            ([], False, visible),
            (["-A"], False, almost_all),
            (["-a"], False, all_names),
            (["-la"], True, all_names),
            (["-al"], True, all_names),
            (["-lA"], True, almost_all),
            (["-aA"], False, all_names),
            (["-Aa"], False, all_names),
            (["--", "-2"], False, [b"-2"]),
            ([".hidden"], False, [b".hidden"]),
        ]
        for args, detail, names in cases:
            with self.subTest(args=args):
                result = self.run_cli("ls", args)
                self.assertEqual((result.returncode, result.stderr), (0, b""))
                rows = result.stdout.splitlines()
                if detail:
                    for row in rows:
                        kind, readonly, links, size, *_, name = row.split()
                        self.assertEqual(kind, b"d" if name.endswith(b"/") else b"-")
                        self.assertIn(readonly, (b"--", b"ro"))
                        self.assertGreater(int(links), 0)
                        self.assertGreaterEqual(int(size), 0)
                    rows = [row.rsplit(b" ", 1)[-1] for row in rows]
                self.assertEqual(rows, names)

        for flag, option in [("-lh", "-h"), ("-lZ", "-Z"), ("--bogus", "--bogus")]:
            with self.subTest(flag=flag):
                result = self.run_cli("ls", [flag])
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertTrue(result.stderr.startswith(f"ls: unknown option {option} (".encode()),
                                result.stderr)


if __name__ == "__main__":
    unittest.main()
