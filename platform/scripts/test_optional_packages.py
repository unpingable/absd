"""Controls for the optional-package boundaries in the operator builder."""

import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operator_image as oi
import optional_packages as op


class PackageTests(unittest.TestCase):
    def test_site_import_refuses_copyleft_under_an_unrelated_name(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            etc = root / "site"
            etc.mkdir()
            (root / "operator/etc").mkdir(parents=True)
            (root / "provenance").mkdir()
            (root / "provenance/config.toml").write_text("[source]\n")
            marker = ("SPDX-" + "License-Identifier: " + "G" + "PL-2.0-only\n").encode()
            (etc / "vendor-config").write_bytes(marker)
            with self.assertRaisesRegex(oi.Failed, "base image.*vendor-config"):
                oi.etc_files(etc, root)
            (etc / "vendor-config").write_bytes(b"# site configuration\n")
            self.assertIn(("/etc/vendor-config", b"# site configuration\n"), oi.etc_files(etc, root))

    def test_site_spdx_expressions_and_exact_election(self):
        gpl = "G" + "PL-2.0-only"
        choice = f"{gpl} OR MIT"
        fixtures = {
            "affero": ("AG" + "PL-3.0-only", "# {}", False),
            "unelected": (choice, "# {}", False),
            "all-permissive-unelected": ("MIT OR Apache-2.0", "# {}", False),
            "conjunction": (f"MIT AND {gpl}", "# {}", False),
            "exception": (f"{gpl} WITH Classpath-exception-2.0", "# {}", False),
            "parentheses": (f"({gpl})", "# {}", False),
            "comment": (gpl, "<!-- {} -->", False),
            "unknown": ("Nonexistent-1.0", "# {}", False),
            "malformed": ("MIT AND", "# {}", False),
            "blank": ("", "# {}", False),
            "permissive": ("(MIT AND Apache-2.0 WITH LLVM-exception)", "/* {} */", True),
        }
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            etc = root / "operator/etc"
            etc.mkdir(parents=True)
            config = root / "provenance/config.toml"
            config.parent.mkdir()
            policy = (oi.ROOT / "provenance/config.toml").read_text()
            policy = "\n".join(line for line in policy.splitlines() if not line.startswith("optional_packages"))
            config.write_text(policy)
            target = etc / "vendor-config"
            with patch.object(oi, "ROOT", root):
                for name, (expression, wrapper, eligible) in fixtures.items():
                    with self.subTest(name=name):
                        data = (wrapper.format("SPDX-" + "License-Identifier: " + expression) + "\n").encode()
                        target.write_bytes(data)
                        if eligible:
                            self.assertIn(("/etc/vendor-config", data), oi.etc_files(root=root))
                        else:
                            with self.assertRaisesRegex(oi.Failed, "base image.*vendor-config"):
                                oi.etc_files(root=root)
                data = ("# SPDX-" + "License-Identifier: " + choice + "\n").encode()
                target.write_bytes(data)
                election = (
                    "\n[[licence_policy.election]]\n"
                    'component = "file:/etc/vendor-config"\n'
                    f'versions = ["{op.digest(data)}"]\n'
                    f'expression = "{choice}"\n'
                    'elected = "MIT"\n'
                    'decision = "fixture election"\n'
                )
                config.write_text(policy + election.replace("/etc/vendor-config", "/etc/other"))
                with self.assertRaisesRegex(oi.Failed, "base image.*vendor-config"):
                    oi.etc_files(root=root)
                config.write_text(policy + election.replace('elected = "MIT"', 'elected = "Apache-2.0"'))
                with self.assertRaisesRegex(oi.Failed, "base image.*vendor-config"):
                    oi.etc_files(root=root)
                config.write_text(policy + election)
                self.assertIn(("/etc/vendor-config", data), oi.etc_files(root=root))
                target.write_bytes(data + b"# changed after election\n")
                with self.assertRaisesRegex(oi.Failed, "base image.*vendor-config"):
                    oi.etc_files(root=root)

    def test_site_import_reads_spdx_tags_in_comments(self):
        wrappers = ("int x; // {}", "int x; /* {} */", "REM {}", "@rem {}", "@c {}",
                    "; {}", "-- {}", "% {}", "x = 1; {}", "x = 1 -- {}", "x = 1 % {}")
        with tempfile.TemporaryDirectory() as scratch:
            etc = Path(scratch)
            target = etc / "vendor-config"
            tag = "SPDX-" + "License-Identifier: "
            for wrapper in wrappers:
                with self.subTest(comment=wrapper):
                    data = (wrapper.format(tag + "MIT") + "\n").encode()
                    target.write_bytes(data)
                    self.assertIn(("/etc/vendor-config", data), oi.etc_files(etc))
                    target.write_text(wrapper.format(tag + "G" + "PL-2.0-only") + "\n")
                    with self.assertRaisesRegex(oi.Failed, "base image.*vendor-config"):
                        oi.etc_files(etc)
            data = ('const char *s = "// ' + tag + 'G' + 'PL-2.0-only";\n').encode()
            target.write_bytes(data)
            self.assertIn(("/etc/vendor-config", data), oi.etc_files(etc))

    def test_base_elf_uses_source_provenance_after_object_rename(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            config = root / "provenance/config.toml"
            config.parent.mkdir()
            policy = (oi.ROOT / "provenance/config.toml").read_text()
            policy = "\n".join(line for line in policy.splitlines() if not line.startswith("optional_packages"))
            binary = root / "commands/worker.elf"
            binary.parent.mkdir()
            link_map = binary.with_suffix(".map")
            source = root / "app.c"
            source.write_text("int app(void) { return 0; }\n")
            original = root / "original.o"
            renamed = root / "innocuous.o"
            subprocess.run(["cc", "-c", source, "-o", original], check=True)
            original.rename(renamed)
            subprocess.run(["ld.lld-17", "-e", "app", "-Map", link_map, renamed, "-o", binary], check=True)
            provenance = root / "provenance.toml"
            rule = ('version = 1\n[[files]]\npath = "app.c"\nclass = "imported"\n'
                    'origin = "fixture"\n')
            provenance.write_text(rule + 'license = "' + "G" + 'PL-2.0-or-later"\n')
            elf_bytes = binary.read_bytes()
            map_bytes = link_map.read_bytes()
            object_bytes = renamed.read_bytes()
            record = (
                "\n[[licence_policy.link]]\n"
                f'elf_sha256 = "{op.digest(elf_bytes)}"\n'
                f'map_sha256 = "{op.digest(map_bytes)}"\n'
            )
            inputs = ('[licence_policy.link.inputs]\n'
                      f'"{renamed}" = {{ sha256 = "{op.digest(object_bytes)}", '
                      f'sources = {{ "app.c" = "{op.digest(source.read_bytes())}" }} }}\n')
            with patch.object(oi, "ROOT", root):
                with self.subTest(case="unrecorded"):
                    config.write_text(policy)
                    with self.assertRaisesRegex(oi.Failed, "base link.*needs one provenance record"):
                        oi.require_base_elfs([binary])
                with self.subTest(case="unrecorded input"):
                    config.write_text(policy + record + "inputs = {}\n")
                    with self.assertRaisesRegex(oi.Failed, "base link.*innocuous.o.*no input provenance"):
                        oi.require_base_elfs([binary])
                config.write_text(policy + record + inputs)
                with self.subTest(case="copyleft provenance"):
                    with self.assertRaisesRegex(oi.Failed, "base link.*innocuous.o.*app.c"):
                        oi.require_base_elfs([binary])
                provenance.write_text(rule + 'license = "MIT"\n')
                oi.require_base_elfs([binary])
                with (patch.object(oi, "command_names", return_value=[binary.name]),
                      patch.object(oi, "PORTS", []), patch.object(oi, "RUST_PORTS", []),
                      patch.object(oi, "c_ports_installed", return_value={}),
                      patch.object(oi.native_c, "files", return_value=[]),
                      patch.object(oi.ssh_absd, "manual", return_value=[]),
                      patch.object(oi.manual_coverage, "check")):
                    self.assertIn(("/bin/worker.elf", elf_bytes), oi.system_files(root))
                    with self.subTest(case="base composition without map"):
                        link_map.unlink()
                        with self.assertRaisesRegex(oi.Failed, "base link.*worker.elf.*map required"):
                            oi.system_files(root)
                    link_map.write_bytes(map_bytes)
                with self.subTest(case="map deleted after admission"):
                    link_map.unlink()
                    with self.assertRaisesRegex(oi.Failed, "base link.*worker.elf.*map required"):
                        oi.require_base_elfs([binary])
                link_map.write_bytes(map_bytes)
                with self.subTest(case="different ELF with old map"):
                    binary.write_bytes(elf_bytes + b"changed")
                    with self.assertRaisesRegex(oi.Failed, "base link.*needs one provenance record"):
                        oi.require_base_elfs([binary])
                    binary.write_bytes(elf_bytes)
                with self.subTest(case="changed object after link"):
                    renamed.write_bytes(object_bytes + b"changed")
                    with self.assertRaisesRegex(oi.Failed, "base link.*innocuous.o.*provenance digest"):
                        oi.require_base_elfs([binary])
                    renamed.write_bytes(object_bytes)
                with self.subTest(case="changed provenance source"):
                    source.write_text("int app(void) { return 1; }\n")
                    with self.assertRaisesRegex(oi.Failed, "base link.*app.c.*digest"):
                        oi.require_base_elfs([binary])

    def test_exact_byte_specializations_also_require_maps(self):
        elf = b"\x7fELF fixture with exact bytes admitted by the specialized reader"
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for name, cports, private_fetch in (
                    ("printf", {"printf": elf}, None), ("https-fetch", {}, root / "receipt.json")):
                with (self.subTest(name=name),
                      patch.object(oi, "command_names", return_value=[name]),
                      patch.object(oi, "PORTS", list(cports)),
                      patch.object(oi, "RUST_PORTS", []),
                      patch.object(oi, "c_ports_installed", return_value=cports),
                      patch.object(oi, "private_https_fetch_bytes", return_value=elf),
                      patch.object(oi.native_c, "files", return_value=[]),
                      patch.object(oi.ssh_absd, "manual", return_value=[]),
                      patch.object(oi.manual_coverage, "check")):
                    with self.assertRaisesRegex(oi.Failed, f"{name}.*map required"):
                        oi.system_files(root, private_https_fetch_receipt=private_fetch)

    def test_install_refuses_an_incomplete_package_before_staging(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            bundle = root / "dos"
            bundle.mkdir()
            declaration = oi.ROOT / "compat/dosbox/package.toml"
            (bundle / "package.toml").write_bytes(declaration.read_bytes())
            (bundle / "SHA256SUMS").write_text("")
            destination = root / "installed"
            result = subprocess.run(
                ["python3", "-I", str(Path(__file__).with_name("dos-package.py")), "install", bundle, destination],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("missing package files", result.stderr)
            self.assertIn("sources/dosbox-0.74-3.tar.gz", result.stderr)
            self.assertIn("sources/absd-runtime.tar.gz", result.stderr)
            self.assertIn("sources/absd-utils.tar.gz", result.stderr)
            self.assertFalse(destination.exists())

    def test_package_requires_source_notice_and_relink_files(self):
        with tempfile.TemporaryDirectory() as scratch:
            bundle = Path(scratch)
            notice = b"licence text\n"
            source = bundle / "app.tar.gz"
            with tarfile.open(source, "w:gz") as tar:
                header = tarfile.TarInfo("COPYING")
                header.size = len(notice)
                tar.addfile(header, io.BytesIO(notice))
            package = {"payload": "binary", "relink": ["rebuild.sh"], "notices": ["COPYING"],
                       "component": [{"archive": source.name, "sha256": op.digest(source.read_bytes()),
                                      "member": "COPYING", "notice": "COPYING"}]}
            (bundle / "binary").write_bytes(b"\x7fELF test")
            (bundle / "package.toml").write_text("fixture\n")
            (bundle / "rebuild.sh").write_text("recipe\n")
            (bundle / "COPYING").write_bytes(notice)
            receipt = op.package_files(bundle, package)
            for name in ("COPYING", source.name, "rebuild.sh"):
                path = bundle / name
                data = path.read_bytes()
                path.unlink()
                with self.assertRaisesRegex(op.InvalidPackage, "missing package files: " + name):
                    op.package_files(bundle, package)
                path.write_bytes(data)
            self.assertEqual(op.package_files(bundle, package), receipt)


if __name__ == "__main__":
    unittest.main()
