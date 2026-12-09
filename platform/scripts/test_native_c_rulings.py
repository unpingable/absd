#!/usr/bin/env python3
"""The owner's 2026-12-03 rulings on the LLVMSupport texts in the native C
tools (#121) are recorded where the licence gate and the notices read them:
Spencer-94 AND BSD-3-Clause, the bundled Unicode notice as its own LicenseRef
(not the SPDX Unicode-DFS-2015 form) and the Solar Designer MD5 LicenseRef."""
import pathlib
import sys
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import provenance as pv  # noqa: E402

TERMS = ("Spencer-94", "LicenseRef-Unicode-DFS-2015-bundled", "LicenseRef-llvm-MD5-Solar-Designer")
COMPONENTS = {"Henry Spencer regex in LLVMSupport": "Spencer-94 AND BSD-3-Clause",
              "Unicode ConvertUTF in LLVMSupport": "LicenseRef-Unicode-DFS-2015-bundled",
              "MD5 (Solar Designer) in LLVMSupport": "LicenseRef-llvm-MD5-Solar-Designer"}
NOTICES = ROOT / "provenance/linked-notices/native-c-197/llvm-support/NOTICES.txt"


class Rulings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = tomllib.loads((ROOT / "provenance/config.toml").read_text())
        cls.policy = cls.config["licence_policy"]
        artifact = [a for a in cls.config["artifact"] if a["name"] == "native-c-toolchain"][0]
        cls.components = {c["name"]: c for c in artifact["component"]}

    def test_the_three_terms_are_allowed_and_none_pending(self):
        for term in TERMS:
            self.assertIn(term, self.policy["allowed"])
        self.assertEqual(self.policy.get("pending", []), [])

    def test_components_carry_the_ruled_expressions_and_the_gate_accepts_them(self):
        for name, expression in COMPONENTS.items():
            component = self.components[name]
            self.assertEqual(component["license"], expression)
            self.assertIn("Owner 2026-12-03", " ".join(component.get("actions", [])))
            ok, _, why = pv.judge_licence(expression, self.policy)
            self.assertTrue(ok, f"{name}: {why}")

    def test_unicode_is_not_identified_as_the_spdx_form(self):
        self.assertNotIn("Unicode-DFS-2015", [c["license"] for c in self.components.values()])
        self.assertNotIn("Unicode-DFS-2015", self.policy["allowed"])
        row = [l for l in NOTICES.read_text().splitlines() if l.startswith("libLLVMSupport.a(ConvertUTF.cpp.o)")]
        self.assertEqual(len(row), 1)
        self.assertTrue(row[0].endswith("\tLicenseRef-Unicode-DFS-2015-bundled"), row)
        record = " ".join((ROOT / "provenance/native-c-licence-texts.md").read_text().split())
        self.assertIn("LicenseRef-Unicode-DFS-2015-bundled", record)
        self.assertIn("not a legal opinion", record)

    def test_md5_notice_keeps_the_public_domain_statement_and_the_fallback_grant(self):
        text = " ".join(" ".join(line.lstrip(" */") for line in NOTICES.read_text().splitlines()).split())
        for words in ("No copyright is claimed, and the software is hereby placed in the public domain.",
                      "Redistribution and use in source and binary forms, with or without modification, are permitted."):
            self.assertIn(words, text)

    def test_spencer_credit_is_in_the_release_documentation(self):
        self.assertIn("written by Henry Spencer", (ROOT / "docs/RELEASE-ACKNOWLEDGEMENTS.md").read_text())

    def test_the_shipped_notice_no_longer_calls_the_rulings_open(self):
        notice = " ".join((ROOT / "operator/native-c.NOTICE").read_text().split())
        self.assertNotIn("await the owner's rulings", notice)
        self.assertIn("The owner accepted Spencer-94 AND BSD-3-Clause", notice)


if __name__ == "__main__":
    unittest.main()
