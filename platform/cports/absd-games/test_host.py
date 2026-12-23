"""Check the adapted host programs used to generate the deployed databases."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

BIN = Path(sys.argv.pop(1))
WORK = Path(sys.argv.pop(1))
PORT = Path(__file__).resolve().parent
UNIX_DISC_HORSE_SHA256 = "718dae43bcdcdeba829870d3b56255b2cc1c0c7960468181c8a8d24e10021daf"


class Games(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=WORK)
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.env = dict(os.environ, LC_ALL="C", FORTUNE_PATH=str(self.work), ABSD_GAMES_SEED="42")

    def invoke(self, name, *args, input=None, status=0):
        result = subprocess.run(
            [BIN / name, *args], input=input, cwd=self.work, env=self.env,
            capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, status, result)
        return result

    def test_index_round_trip_and_custom_selection(self):
        custom = b"first local fortune\n%\nsecond local fortune\n"
        (self.work / "local").write_bytes(custom)
        self.invoke("strfile", "-s", "local")
        self.assertEqual(self.invoke("unstr", "local").stdout, custom)
        self.assertIn(self.invoke("fortune", "local").stdout, custom.split(b"%\n"))
        self.assertIn(self.invoke("fortune", "./local").stdout, custom.split(b"%\n"))

        self.assertEqual(self.invoke("fortune", "-l", "local", status=1).stdout, b"")
        self.invoke("strfile", "local", "./local", status=1)
        self.assertEqual((self.work / "local").read_bytes(), custom)
        (self.work / "leading").write_bytes(b"%\n%\n" + custom)
        self.invoke("strfile", "-s", "leading")
        self.assertEqual(self.invoke("unstr", "leading").stdout, custom)

        index = self.work / "local.dat"
        index.write_bytes(index.read_bytes()[:-8])
        self.assertEqual(self.invoke("fortune", "./local", status=1).stdout, b"")
        index.unlink()
        self.assertEqual(self.invoke("fortune", "./local", status=1).stdout, b"")
        self.invoke("strfile", "-s", "local")
        self.assertEqual(self.invoke("unstr", "local").stdout, custom)

    def test_named_and_default_databases(self):
        absd_entries = (
            b"Reduce unnecessary requirements.\n"
            b"Reuse existing implementations.\n"
            b"Recycle accepted but forgotten work.\n",
            b"Before inventing a solution,\n"
            b"check whether we invented it last Tuesday.\n",
        )
        database = self.work / "databases"
        database.mkdir()
        self.env["FORTUNE_PATH"] = str(database)
        for name in ("absd", "fortunes", "unix-disc-horse"):
            corpus = database / name
            corpus.write_bytes((PORT / "data" / name).read_bytes())
            self.invoke("strfile", "-s", corpus)

        self.assertEqual(self.invoke("fortune", "-f", "absd").stderr, b"___% absd\n")
        self.assertEqual(self.invoke("fortune", "-f").stderr, b"___% fortunes\n")
        self.assertEqual(
            self.invoke("fortune", "-f", "unix-disc-horse").stderr,
            b"___% unix-disc-horse\n",
        )
        traditional = (database / "fortunes").read_bytes().split(b"%\n")
        self.assertIn(self.invoke("fortune").stdout, traditional)
        self.assertIn(self.invoke("fortune", "absd").stdout, absd_entries)
        self.assertEqual((database / "absd").read_bytes(), b"%\n".join(absd_entries))

        satire = database / "unix-disc-horse"
        source = satire.read_bytes()
        self.assertEqual(self.invoke("unstr", satire).stdout, source)
        entries = [entry + b"\n" for entry in source.removesuffix(b"\n").split(b"\n%\n")]
        self.assertIn(self.invoke("fortune", satire).stdout, entries)
        self.assertIn(self.invoke("fortune", "unix-disc-horse").stdout, entries)

    def test_unix_disc_horse_source(self):
        raw = (PORT / "data" / "unix-disc-horse").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), UNIX_DISC_HORSE_SHA256,
                         "unix-disc-horse differs from the supplied corpus")
        source = raw.decode("utf-8")
        self.assertTrue(source.endswith("\n"))
        self.assertNotIn("\r", source)
        self.assertNotIn("\0", source)
        self.assertFalse(source.startswith("%\n"))
        self.assertEqual(source.split("\n").count("%"), 63)
        entries = source.split("\n%\n")
        self.assertEqual(len(entries), 64)
        self.assertTrue(all(entry.strip() for entry in entries))
        self.assertEqual(len(set(entries)), len(entries))
        normalized = {"".join(c for c in entry.casefold() if c.isalnum()) for entry in entries}
        self.assertEqual(len(normalized), len(entries))

    def test_text_tools(self):
        self.assertEqual(self.invoke("number", "-l", "42").stdout, b"forty-two\n")
        self.assertEqual(self.invoke("morse", "-s", "SOS").stdout.split(), [b"...", b"---", b"..."])
        self.assertEqual(self.invoke("morse", "-r", input=b"... --- ...\n").stdout, b"sos\n")
        self.assertEqual(self.invoke("caesar", "13", input=b"Uryyb\n").stdout, b"Hello\n")
        self.assertEqual(self.invoke("factor", "42").stdout, b"42: 2 3 7\n")
        self.assertEqual(self.invoke("primes", "2", "13").stdout, b"2\n3\n5\n7\n11\n")
        self.assertEqual(self.invoke("random", "1", input=b"one\ntwo\n").stdout, b"one\ntwo\n")
        self.assertEqual(self.invoke("random", "-e", "1").stdout, b"")
        self.assertIn(b"The Moon", self.invoke("pom", "-d", "2026.12.12", "-t", "00:00:00").stdout)
        self.assertIn(b"#", self.invoke("banner", "-w", "20", "ABSD").stdout)

    def test_arithmetic(self):
        args = ("-o", "+", "-r", "9")
        first = self.invoke("arithmetic", *args, input=b"").stdout
        self.assertEqual(self.invoke("arithmetic", *args, input=b"").stdout, first)
        prompt = re.match(rb"\s*([0-9]+) \+ ([0-9]+) = ", first)
        self.assertIsNotNone(prompt, first)
        correct = sum(map(int, prompt.groups()))
        result = self.invoke("arithmetic", *args, input=f"bad\n99\n{correct}\n".encode())
        self.assertIn(b"Please type a number.", result.stdout)
        self.assertIn(b"What?", result.stdout)
        self.assertIn(b"Right!", result.stdout)

    def test_wump_turn_quit_and_relaunch(self):
        played = self.invoke("wump", input=b"y\ns 0\nq\nn\n").stdout
        self.assertIn(b"Follow the numbered tunnels", played)
        self.assertIn(b"*thunk*", played)
        self.assertTrue(played.count(b"Move or shoot?") == 2 or b"Care to play another game?" in played)
        self.assertIn(b"Move or shoot?", self.invoke("wump", input=b"n\nq\n").stdout)


if __name__ == "__main__":
    unittest.main()
