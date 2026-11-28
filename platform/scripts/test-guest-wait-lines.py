#!/usr/bin/env python3
"""Live guest waits read only complete lines: a buffer that ends mid-number never matches early.

merge73 deck r2 failed falsely because a harness searched a growing serial log with `$` under re.M, and `$`
also matches at the end of the buffer: a half-written "tick=254" read as 254. These helpers poll a log or a
decoded worker stream while the guest is still writing it, and decide on captured numbers. Each is fed a
buffer that ends inside a number (it must not match or count), then the completed line (it must read the
whole value):

  net-matrix.py wait_output            NETD TCP READY ... sockets=(\\d+)
  contain-matrix.py Boot.await_worker  sshd: conn N: from SOURCE:PORT
  link-matrix.py SSH NET / TX polls    link_errors=(\\d+)$, no_carrier=(\\d+)$
  ssh_absd.py AbsdTarget.live_images   USER EXIT pid=(\\d+)
  clang-guest-matrix.py capacity       SERVED CAPACITY ... heap_pages_peak=(\\d+)

Usage: test-guest-wait-lines.py [--mutants]
"""
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))  # the scripts import their siblings
OVERRIDE = {}  # script name -> mutated text, for --mutants
MIRRORS = []  # mirror directories made for mutants, removed after each one


def load(name):
    """Load scripts/NAME (or its mutated text) as a fresh module."""
    path = SCRIPTS / name
    if name in OVERRIDE:
        # A mirror of scripts/ (symlinks) with only NAME replaced: the scripts load siblings beside themselves.
        temporary = Path(tempfile.mkdtemp(prefix="absd-guest-wait-"))
        MIRRORS.append(temporary)
        for entry in SCRIPTS.iterdir():
            if entry.name != name:
                (temporary / entry.name).symlink_to(entry)
        path = temporary / name
        path.write_text(OVERRIDE[name])
    spec = importlib.util.spec_from_file_location("gw_" + name.replace("-", "_").removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def net_matrix():
    return load("net-matrix.py")


def contain_matrix():
    return load("contain-matrix.py")


def link_matrix():
    return load("link-matrix.py")


def ssh_absd():
    return load("ssh_absd.py")


def clang_matrix():
    return load("clang-guest-matrix.py")


class Feed:
    """Successive reads of a growing buffer; the last one repeats."""

    def __init__(self, *reads):
        self.reads = list(reads)

    def __call__(self, *args, **kwargs):
        return self.reads.pop(0) if len(self.reads) > 1 else self.reads[0]


class Running:
    returncode = None

    def poll(self):
        return None


class GuestWaitLines(unittest.TestCase):
    def test_net_wait_output_reads_complete_lines(self):
        net = net_matrix()
        net.time.sleep = lambda seconds: None
        pattern = rb"NETD TCP READY .* sockets=(\d+)"
        net.stdout_of = Feed(b"NETD TCP READY port=7 sockets=1")
        with self.assertRaises(SystemExit):  # timed out: the half-written line never matched
            net.wait_output("unused", pattern, Running(), timeout=0.2)
        net.stdout_of = Feed(b"NETD TCP READY port=7 sockets=1", b"NETD TCP READY port=7 sockets=12\n")
        self.assertEqual(net.wait_output("unused", pattern, Running(), timeout=5)[1], b"12")

    def test_contain_await_worker_reads_complete_lines(self):
        contain = contain_matrix()
        contain.time.sleep = lambda seconds: None
        pattern = r"^sshd: conn (\d+): from (.+):(\d+)(?=\r?\n|$)"
        boot = types.SimpleNamespace(worker=Feed("sshd: conn 3: from 10.0.2.2:4"))
        with self.assertRaises(contain.CaseFailed):
            contain.Boot.await_worker(boot, pattern, timeout=0.2)
        boot = types.SimpleNamespace(worker=Feed("sshd: conn 3: from 10.0.2.2:4", "sshd: conn 3: from 10.0.2.2:40022\n"))
        self.assertEqual(contain.Boot.await_worker(boot, pattern, timeout=5)[3], "40022")

    def test_link_polls_read_complete_lines(self):
        link = link_matrix()
        partial = "SSH NET TX held=1 no_carrier=1"
        self.assertEqual(link.TX.findall(link.LinkMatrix.complete(partial)), [])
        self.assertEqual(link.TX.findall(link.LinkMatrix.complete(partial + "2\n")), [("1", "12")])
        source = (SCRIPTS / "link-matrix.py").read_text() if "link-matrix.py" not in OVERRIDE else OVERRIDE["link-matrix.py"]
        self.assertIn("NET.findall(self.complete(self.part()[1]))", source)
        self.assertIn("TX.findall(self.complete(self.part()[1]))", source)

    def test_live_images_reads_complete_lines(self):
        ssh = ssh_absd()
        # pid 1 and pid 12 are live; the log ends inside "USER EXIT pid=12". Read early, it would end pid 1.
        spawned = "SPAWN OK pid=1 parent=3 program=image\nSPAWN OK pid=12 parent=3 program=image\n"
        target = types.SimpleNamespace(serial=lambda: spawned + "USER EXIT pid=1")
        self.assertEqual(ssh.AbsdTarget.live_images(target), {"1": "3", "12": "3"})
        target = types.SimpleNamespace(serial=lambda: spawned + "USER EXIT pid=12\n")
        self.assertEqual(ssh.AbsdTarget.live_images(target), {"1": "3"})

    def test_clang_capacity_reads_complete_lines(self):
        clang = clang_matrix()
        record = ("SERVED CAPACITY boot=ab accepted_reclaimed=4 slots=2 pool=2 processes=3 handles=9 pipes=2 "
                  "cells=1 frames=812 heap_pages_peak=25")
        matrix = types.SimpleNamespace(t=types.SimpleNamespace(output=lambda: record))
        self.assertEqual(clang.ClangMatrix.capacity(matrix), [])
        matrix = types.SimpleNamespace(t=types.SimpleNamespace(output=lambda: record + "4\n"))
        rows = clang.ClangMatrix.capacity(matrix)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][-1], "254")


MUTANTS = {
    # name: (script, defect restoring the old whole-buffer search, the test that must fail)
    "net-whole-buffer": ("net-matrix.py", lambda s: s.replace(
        'found = re.search(pattern, text[:text.rfind(b"\\n") + 1])', "found = re.search(pattern, text)", 1),
        "test_net_wait_output_reads_complete_lines"),
    "contain-whole-buffer": ("contain-matrix.py", lambda s: s.replace(
        'match = re.search(pattern, text[:text.rfind("\\n") + 1], re.MULTILINE)',
        "match = re.search(pattern, text, re.MULTILINE)", 1), "test_contain_await_worker_reads_complete_lines"),
    "link-whole-buffer": ("link-matrix.py", lambda s: s.replace(
        'return text[:text.rfind("\\n") + 1]', "return text", 1), "test_link_polls_read_complete_lines"),
    "live-images-whole-buffer": ("ssh_absd.py", lambda s: s.replace(
        '        text = text[:text.rfind("\\n") + 1]\n', "", 1), "test_live_images_reads_complete_lines"),
    "clang-whole-buffer": ("clang-guest-matrix.py", lambda s: s.replace(
        'return SERVED.findall(text[:text.rfind("\\n") + 1])', "return SERVED.findall(text)", 1),
        "test_clang_capacity_reads_complete_lines"),
}


def run_tests(names=None):
    loader = unittest.TestLoader()
    suite = (unittest.TestSuite(loader.loadTestsFromName(f"GuestWaitLines.{n}", sys.modules[__name__]) for n in names)
             if names else loader.loadTestsFromTestCase(GuestWaitLines))
    with open(os.devnull, "w") as sink:
        return unittest.TextTestRunner(stream=sink, verbosity=0).run(suite)


def mutants():
    # The unmutated suite first: a mutant "killed" by a test that already fails proves nothing.
    baseline = run_tests()
    print(f"BASELINE: {'GREEN' if baseline.wasSuccessful() else 'FAIL'}")
    if not baseline.wasSuccessful():
        return 1
    failures = 0
    for name, (script, mutate, pinned) in MUTANTS.items():
        original = (SCRIPTS / script).read_text()
        mutated = mutate(original)
        if mutated == original:
            print(f"MUTANT {name}: ERROR (defect did not apply)")
            failures += 1
            continue
        OVERRIDE[script] = mutated
        try:
            result = run_tests([pinned])
        finally:
            OVERRIDE.pop(script, None)
            while MIRRORS:
                shutil.rmtree(MIRRORS.pop(), ignore_errors=True)
        if result.errors:
            print(f"MUTANT {name}: ERROR (test raised: {result.errors[0][1].strip().splitlines()[-1]})")
            failures += 1
            continue
        killed = not result.wasSuccessful()
        print(f"MUTANT {name}: {'RED (killed by ' + pinned + ')' if killed else 'SURVIVED'}")
        failures += not killed
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--mutants"]:
        raise SystemExit(mutants())
    if sys.argv[1:]:
        raise SystemExit(__doc__)
    unittest.main(argv=[sys.argv[0]])
