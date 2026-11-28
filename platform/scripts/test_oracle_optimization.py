#!/usr/bin/env python3
"""Host-only regressions for production checks under optimized Python."""

import ast
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import types
import unittest


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import console_join  # noqa: E402  (boot_parts reads serial through console_join.rejoin)


def oracle_sources():
    """Audit tracked Python, including documentation; preserve old receipts."""
    paths = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-files", "*.py"], text=True).splitlines()
    for name in paths:
        path = Path(name)
        if (name.startswith("userland/") or "test" in path.stem or
                name == "docs/user-tools-20261008/receipts/rg-operator-qual.py"):
            continue
        source = (ROOT / path).read_text()
        tree = ast.parse(source, filename=name)
        if any(isinstance(node, ast.Assert) or
               isinstance(node, ast.FunctionDef) and node.name == "_oracle_require"
               for node in ast.walk(tree)):
            yield name, tree


def extracted(filename, function, **namespace):
    """Exercise actual predicates with -OO semantics, independently of refusal."""
    tree = ast.parse((ROOT / "scripts" / filename).read_text())
    definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                   and node.name in ("_oracle_require", function)]
    exec(compile(ast.Module(body=definitions, type_ignores=[]), filename, "exec", optimize=2),
         namespace)
    return namespace[function]


def holder_snippet():
    shell = (ROOT / "scripts/check-channel-holder.sh").read_text()
    return shell.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]


class Optimization(unittest.TestCase):
    def run_holder_snippet(self, *, optimized, remove_refusal=False, valid=False):
        snippet = holder_snippet()
        if remove_refusal:
            tree = ast.parse(snippet)
            tree.body = [node for node in tree.body if not
                         (isinstance(node, ast.If) and "__debug__" in ast.unparse(node.test))]
            snippet = ast.unparse(tree)
        with tempfile.TemporaryDirectory(prefix="absd-holder-oracle-") as temporary:
            root = Path(temporary)
            out = root / "out"
            out.mkdir()
            content = '#[path = "../../runtime/src/fsd.rs"]\n' if valid else "// missing module path\n"
            for name in ("fsd/tests/fixtures/runtime_holder_original.rs",
                         "fsd/tests/runtime_holder_exhaustion.rs"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            command = [sys.executable, "-I"] + (["-O"] if optimized else [])
            result = subprocess.run(command + ["-", str(root), str(out)], input=snippet,
                                    capture_output=True, text=True,
                                    env=dict(os.environ, PYTHONOPTIMIZE="1"))
            generated = {path.name: path.read_text() for path in out.iterdir()}
            return result, generated

    def test_holder_snippet_direct_optimization_refuses(self):
        result, generated = self.run_holder_snippet(optimized=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("optimized Python", result.stderr)
        self.assertEqual(generated, {})

    def test_holder_snippet_predicate_survives_optimization(self):
        result, generated = self.run_holder_snippet(optimized=True, remove_refusal=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected exactly one runtime module path", result.stderr)
        self.assertEqual(generated, {})

    def test_holder_snippet_valid_source_ignores_inherited_optimization(self):
        result, generated = self.run_holder_snippet(optimized=False, valid=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(generated), {"original-fixture.rs", "repaired-fixture.rs"})
        for source in generated.values():
            self.assertNotIn('../../runtime/src/fsd.rs', source)

    def test_every_production_assertion_is_explicit(self):
        sources = list(oracle_sources())
        self.assertGreaterEqual(len(sources), 51)
        for name, tree in sources:
            with self.subTest(path=name):
                self.assertFalse([node.lineno for node in ast.walk(tree)
                                  if isinstance(node, ast.Assert)], name)

    def test_direct_optimized_oracles_refuse(self):
        for name, _ in oracle_sources():
            with self.subTest(path=name):
                result = subprocess.run([sys.executable, "-I", "-O", str(ROOT / name)],
                                        capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("optimized Python", result.stderr)

    def test_deficient_boot_log_fails_even_without_refusal(self):
        served = types.SimpleNamespace(captured_all=lambda raw: [])
        log = types.SimpleNamespace(read_bytes=lambda: b"ABSD KERNEL BOOT\nmissing capture\n")
        target = types.SimpleNamespace(log=log)
        boot_parts = extracted("survival-recovery.py", "boot_parts", served=served,
                               console_join=console_join)
        with self.assertRaises(AssertionError):
            boot_parts(target)

    def test_matching_boot_log_still_passes(self):
        served = types.SimpleNamespace(captured_all=lambda raw: [b"worker output"])
        log = types.SimpleNamespace(read_bytes=lambda: b"ABSD KERNEL BOOT\nserial\n")
        target = types.SimpleNamespace(log=log)
        boot_parts = extracted("survival-recovery.py", "boot_parts", served=served,
                               console_join=console_join)
        self.assertEqual(boot_parts(target), [("serial\n", b"worker output")])

    def test_integer_predicates_survive_optimization(self):
        number = extracted("native-echo-wire-matrix.py", "number", re=re)
        for value in ("-1", "01", str(2 ** 64)):
            with self.subTest(value=value), self.assertRaises(AssertionError):
                number({"bytes": value}, "bytes")
        self.assertEqual(number({"bytes": "0"}, "bytes"), 0)
        self.assertEqual(number({"bytes": str(2 ** 64 - 1)}, "bytes"), 2 ** 64 - 1)

    def test_isolated_import_ignores_inherited_optimization(self):
        source = ROOT / "scripts/native-ipv6-accounting.py"
        program = ("import importlib.util; "
                   f"s=importlib.util.spec_from_file_location('oracle', {str(source)!r}); "
                   "m=importlib.util.module_from_spec(s); s.loader.exec_module(m)")
        result = subprocess.run([sys.executable, "-I", "-c", program], capture_output=True,
                                text=True, env=dict(os.environ, PYTHONOPTIMIZE="1"))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_failure_messages_are_lazy(self):
        for name, tree in oracle_sources():
            helper = next((node for node in tree.body if isinstance(node, ast.FunctionDef)
                           and node.name == "_oracle_require"), None)
            if helper is None:
                continue
            with self.subTest(path=name):
                namespace = {}
                exec(compile(ast.Module(body=[helper], type_ignores=[]), name, "exec", optimize=2),
                     namespace)
                require = namespace["_oracle_require"]
                require(True, lambda: 1 / 0)
                with self.assertRaisesRegex(AssertionError, "missing evidence"):
                    require(False, lambda: "missing evidence")
                with self.assertRaisesRegex(AssertionError, "oracle check failed"):
                    require(False)


if __name__ == "__main__":
    unittest.main()
