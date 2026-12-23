#!/usr/bin/env python3
import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-runtime-memory-smp-recipes.py"
REQUEST = SCRIPT.parent.parent / "tests/fixtures/runtime-memory-smp-recipes.md"
SPEC = importlib.util.spec_from_file_location("runtime_recipes", SCRIPT)
recipes = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recipes)

FEATURES = {
    "memory-object-experiment",
    "executable-memory-experiment",
    "frame-admission-v0",
    "runtime-memory-smp-test",
    "smp-operator",
}


class RecipeTests(unittest.TestCase):
    def test_external_grub_command_line_is_admitted(self):
        recipes.admit(
            FEATURES,
            "external durable=0 net fsd served smp-operator=2",
            2,
        )

    def test_operator_capacity_and_unbound_disk(self):
        prefix = "external durable=0 net fsd served smp-operator="
        for n in range(2, 9):
            recipes.admit(FEATURES, prefix + str(n), n)
        for words in ("9", "03", "2 nvme-write=absd"):
            with self.assertRaises(ValueError):
                recipes.admit(FEATURES, prefix + words, int(words.split()[0]))

    def test_leading_space_does_not_create_an_external_prefix(self):
        with self.assertRaisesRegex(ValueError, "mode"):
            recipes.admit(
                FEATURES,
                " external durable=0 net fsd served smp-operator=2",
                2,
            )

    def test_tab_is_not_an_operator_token_separator(self):
        with self.assertRaises(ValueError):
            recipes.admit(
                FEATURES,
                "durable=0\tnet fsd served smp-operator=2",
                2,
            )

    def test_scenario_five_requires_its_missing_ack_hook(self):
        recipes.main(REQUEST)
        text = REQUEST.read_text(encoding="utf-8")
        text = text.replace(" runtime-memory-missing-ack", "", 1)
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / REQUEST.name
            candidate.write_text(text, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "^s5:missing-ack$"):
                recipes.main(candidate)


if __name__ == "__main__":
    unittest.main()
