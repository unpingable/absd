"""Fixture controls for the base-link checks and the producer publication steps.

Every refusal below is produced by one named check. Removing the rust_check or
c_check call in optional_packages.base_link, or a producer's copy step, turns a
case red (see CONTROLS at the end of this module).
"""

import hashlib
import io
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import base_link
import operator_image as oi
import optional_packages as op

SCRIPTS = Path(__file__).resolve().parent
REAL_POLICY = (oi.ROOT / "provenance/config.toml").read_text()
GPL = "G" + "PL-2.0-only"
HEADER = "VMA LMA Size Align Out In Symbol\n"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def policy_without_packages(extra=""):
    lines = [line for line in REAL_POLICY.splitlines() if not line.startswith("optional_packages")]
    return "\n".join(lines) + "\n" + extra


def map_row(name):
    return f"  1000 1000 10 1 {name}:(.text)\n"


class Fixture:
    """A synthetic first-party tree with one Rust base ELF and its producer record."""

    def __init__(self, root):
        self.root = root
        (root / "provenance").mkdir()
        (root / "provenance/config.toml").write_text(policy_without_packages())
        (root / "src").mkdir()
        (root / "native").mkdir()
        (root / "out").mkdir()
        (root / "Cargo.toml").write_text('[package]\nname = "fx"\nversion = "0.1.0"\nlicense = "MIT"\n')
        self.rules('license = "MIT"\n')
        self.main = root / "src/main.rs"
        self.main.write_text("fn main() {}\n")
        self.build = root / "build.rs"
        self.build.write_text("fn main() {}\n")
        self.native = root / "native/object.c"
        self.native.write_text("int object(void) { return 0; }\n")
        self.binary = root / "out/worker.elf"
        self.elf = b"\x7fELF fixture worker"
        self.object_rust = str(root / "out/worker.elf.fx.0123-cgu.0.rcgu.o")
        self.object_native = str(root / "out/inert-name.o")

    def rules(self, licence, native_licence=None):
        text = ('version = 1\n[[files]]\npath = ["Cargo.toml", "src/**", "build.rs"]\n'
                f'class = "first-party"\n{licence}')
        if native_licence is not None:
            text += ('[[files]]\npath = "native/**"\nclass = "imported"\norigin = "fixture"\n'
                     f'license = "{native_licence}"\n')
        else:
            text += '[[files]]\npath = "native/**"\nclass = "first-party"\nlicense = "MIT"\n'
        (self.root / "provenance.toml").write_text(text)

    def publish(self, *, native=True, sources=None, native_sources=None, current_sources=None):
        """Write the ELF, its LLD map and the producer record; return the record."""
        root = self.root
        names = [self.object_rust] + ([self.object_native] if native else [])
        link_map = (HEADER + "".join(map_row(name) for name in names)).encode()
        self.binary.write_bytes(self.elf)
        self.binary.with_suffix(".map").write_bytes(link_map)
        current_sources = current_sources or [self.main]
        native_sources = native_sources or [self.native]
        object_sha = digest(b"object bytes")
        inputs = {self.object_rust: {"sha256": digest(b"rust object"), "rust": "current"}}
        record_native = {}
        if native:
            inputs[self.object_native] = {"sha256": object_sha, "native": object_sha}
            record_native[object_sha] = [{
                "sources": {str(p): digest(p.read_bytes()) for p in native_sources},
                "manifest": "", "generated": "", "resource": str(root / "resource")}]
        record = {"schema": 1, "elf_sha256": digest(self.elf), "map_sha256": digest(link_map),
                  "inputs": inputs, "crates": {}, "native": record_native,
                  "current": {"sources": {str(p): digest(p.read_bytes()) for p in current_sources},
                              "manifest": str(root / "Cargo.toml"), "generated": ""}}
        base_link.save(self.binary.with_suffix(".link.json"), record)
        return record

    def admit(self):
        data = self.binary.read_bytes()
        with patch.object(oi, "ROOT", self.root):
            oi.require_base_links([(self.binary, data)], source_root=self.root)


class RustLinkTests(unittest.TestCase):
    def setUp(self):
        self._scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self._scratch.cleanup)
        self.fx = Fixture(Path(self._scratch.name))

    def refused(self, pattern):
        with self.assertRaisesRegex(oi.Failed, pattern):
            self.fx.admit()

    def test_the_valid_synthetic_link_is_admitted(self):
        self.fx.publish()
        self.fx.admit()

    def test_a_deleted_map_is_refused(self):
        self.fx.publish()
        self.fx.admit()
        self.fx.binary.with_suffix(".map").unlink()
        self.refused("worker.elf.*map required for base ELF")

    def test_a_gpl_source_behind_an_inert_object_name_is_refused(self):
        self.fx.rules('license = "MIT"\n', native_licence=GPL)
        self.fx.publish()
        self.refused("not permitted in the base|native/object.c")

    def test_a_gpl_tag_in_build_rs_is_refused(self):
        self.fx.build.write_text(f"// SPDX-License-" f"Identifier: {GPL}\nfn main() {{}}\n")
        self.fx.publish(current_sources=[self.fx.main, self.fx.build])
        self.refused("build.rs")

    def test_a_gpl_native_source_tag_is_refused(self):
        self.fx.native.write_text(f"// SPDX-License-" f"Identifier: {GPL}\nint object(void) {{ return 0; }}\n")
        self.fx.publish()
        self.refused("native/object.c|not permitted in the base")

    def test_inputs_of_the_map_and_record_must_agree(self):
        record = self.fx.publish()
        del record["inputs"][self.fx.object_native]
        base_link.save(self.fx.binary.with_suffix(".link.json"), record)
        self.refused("map and producer inputs differ")

    def test_the_record_must_bind_the_elf_bytes(self):
        self.fx.publish()
        self.fx.binary.write_bytes(self.fx.elf + b"changed")
        self.refused("producer record does not bind ELF and map bytes")

    def test_a_source_changed_after_compilation_is_refused(self):
        self.fx.publish()
        self.fx.main.write_text("fn main() { loop {} }\n")
        self.refused("differs from compiler provenance")

    def test_a_native_object_without_a_compiler_record_is_refused(self):
        record = self.fx.publish()
        record["native"] = {}
        base_link.save(self.fx.binary.with_suffix(".link.json"), record)
        self.refused("no input provenance for linked bytes")


class CPortTests(unittest.TestCase):
    def setUp(self):
        self._scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self._scratch.cleanup)
        self.root = Path(self._scratch.name)

    def audited(self, *, elf=b"\x7fELF audited printf", link_map=b"audited map\n", receipt_map=None):
        root = self.root
        (root / "c/picolibc").mkdir(parents=True, exist_ok=True)
        (root / "userland").mkdir(exist_ok=True)
        (root / "provenance").mkdir(exist_ok=True)
        table = b"table\n"
        (root / "c/picolibc/PROVENANCE.tsv").write_bytes(table)
        receipt = base_link.encode({
            "table_sha256": digest(table), "bound_files": {},
            "inputs": {"port_elf_sha256": {"printf": digest(b"port elf")},
                       "relinked_map_sha256": {"printf": digest(receipt_map or link_map)}}})
        (root / "c/picolibc/receipt.json").write_bytes(receipt)
        config = ('[licence_policy]\n[[licence_policy.member_table]]\npath = "c/picolibc/PROVENANCE.tsv"\n'
                  f'receipt = "c/picolibc/receipt.json"\nreceipt_sha256 = "{digest(receipt)}"\n')
        (root / "provenance/config.toml").write_text(config)
        (root / "userland/PORTS.tsv").write_text(
            "printf\t-\t-\t-\t" + digest(b"port elf") + "\t" + digest(elf) + "\n")
        binary = root / "printf"
        binary.write_bytes(elf)
        binary.with_suffix(".map").write_bytes(link_map)
        return binary, elf

    def admit(self, binary, elf):
        with patch.object(oi, "ROOT", self.root):
            oi.require_base_links([(binary, elf)], source_root=self.root, c_ports=("printf",))

    def test_the_audited_c_port_is_admitted(self):
        self.admit(*self.audited())

    def test_a_c_port_map_that_differs_from_the_receipt_is_refused(self):
        binary, elf = self.audited(receipt_map=b"another map\n")
        with self.assertRaisesRegex(oi.Failed, "printf: ELF or map differs from the audited C-port link"):
            self.admit(binary, elf)

    def test_a_c_port_elf_that_differs_from_the_table_is_refused(self):
        binary, elf = self.audited()
        binary.write_bytes(elf + b"x")
        with self.assertRaisesRegex(oi.Failed, "printf: ELF or map differs from the audited C-port link"):
            self.admit(binary, elf + b"x")

    def test_a_c_port_with_no_map_is_refused(self):
        binary, elf = self.audited()
        binary.with_suffix(".map").unlink()
        with self.assertRaisesRegex(oi.Failed, "printf: map required"):
            self.admit(binary, elf)


class FetchScopeTests(unittest.TestCase):
    """The private fetch election applies to one pinned registry archive only."""

    NAME, VERSION = "webpki-roots", "1.0.12"

    def setUp(self):
        self._scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self._scratch.cleanup)
        self.root = Path(self._scratch.name) / "tree"
        self.root.mkdir()
        self.registry = Path(self._scratch.name) / "registry"

    def crate(self, *, license="CDLA-Permissive-2.0", layout=("src", "cache"), name=None):
        name = name or f"{self.NAME}-{self.VERSION}"
        manifest = f'[package]\nname = "{self.NAME}"\nversion = "{self.VERSION}"\nlicense = "{license}"\n'
        files = {"Cargo.toml": manifest, "src/lib.rs": "pub const DATASET: &[u8] = b\"roots\";\n"}
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
            for relative, text in files.items():
                data = text.encode()
                member = tarfile.TarInfo(f"{name}/{relative}")
                member.size = len(data)
                bundle.addfile(member, io.BytesIO(data))
        archive = buffer.getvalue()
        source = self.registry / layout[0] / "index-a" / name
        cache = self.registry / layout[1] / "index-a"
        for relative, text in files.items():
            (source / relative).parent.mkdir(parents=True, exist_ok=True)
            (source / relative).write_text(text)
        cache.mkdir(parents=True, exist_ok=True)
        (cache / (name + ".crate")).write_bytes(archive)
        (self.root / "tls").mkdir(exist_ok=True)
        (self.root / "tls/Cargo.lock").write_text(
            f'[[package]]\nname = "{self.NAME}"\nversion = "{self.VERSION}"\nchecksum = "{digest(archive)}"\n')
        policy = base_link.tomllib.loads(policy_without_packages())["licence_policy"]
        policy["exception"] = [e for e in policy.get("exception", []) if e["id"] != "webpki-roots-ccadb-dataset"]
        policy["exception"].append({"id": "webpki-roots-ccadb-dataset", "source": digest(archive),
                                    "licence": "CDLA-Permissive-2.0", "reason": "fixture dataset decision"})
        item = {"manifest": str(source / "Cargo.toml"), "generated": "", "resource": "",
                "sources": {str(source / "Cargo.toml"): digest(files["Cargo.toml"].encode()),
                            str(source / "src/lib.rs"): digest(files["src/lib.rs"].encode())}}
        return source, item, policy

    def rules(self):
        spdx = base_link.provenance.spdx_module(base_link.provenance.ROOT)
        (self.root / "provenance.toml").write_text("version = 1\n")
        return spdx.load_inventory(self.root)[0]

    def check(self, item, policy, *, fetch):
        base_link.check_sources(self.root, item, self.rules(), policy, fetch=fetch)

    def test_the_pinned_dataset_is_admitted_only_with_the_private_opt_in(self):
        _, item, policy = self.crate()
        self.check(item, policy, fetch=True)
        with self.assertRaisesRegex(op.InvalidPackage, "CDLA-Permissive-2.0"):
            self.check(item, policy, fetch=False)

    def test_another_package_with_the_same_licence_is_not_elected(self):
        _, item, policy = self.crate()
        package = {"name": "other-roots", "version": self.VERSION, "license": "CDLA-Permissive-2.0"}
        self.assertEqual(base_link.fetch_dataset(self.root, Path(item["manifest"]), item, package, policy), [])

    def test_a_dataset_whose_archive_differs_from_the_lock_is_refused(self):
        _, item, policy = self.crate()
        (self.root / "tls/Cargo.lock").write_text(
            f'[[package]]\nname = "{self.NAME}"\nversion = "{self.VERSION}"\nchecksum = "{"0" * 64}"\n')
        with self.assertRaisesRegex(op.InvalidPackage, "outside the reviewed licence decision"):
            self.check(item, policy, fetch=True)

    def test_a_source_changed_from_the_archive_is_refused(self):
        source, item, policy = self.crate()
        changed = source / "src/lib.rs"
        changed.write_text("pub const DATASET: &[u8] = b\"other\";\n")
        item["sources"][str(changed)] = digest(changed.read_bytes())
        with self.assertRaisesRegex(op.InvalidPackage, "differs from the reviewed dataset archive"):
            self.check(item, policy, fetch=True)

    def test_a_dataset_outside_the_registry_layout_is_refused(self):
        _, item, policy = self.crate(layout=("vendor", "cache"))
        with self.assertRaisesRegex(op.InvalidPackage, "must come from the pinned registry archive"):
            self.check(item, policy, fetch=True)


# Each producer must keep publishing the map and link record beside its ELF.
# The patterns name the exact driver wiring and the copy steps of its outputs.
PRODUCERS = {
    "prepare-and-build.sh": [
        r'ABSD_LINK_DRIVER=\$root/scripts/base_link\.py',
        r'"\$ABSD_LINK_DRIVER" copy ".*/absd_logd" ".*/absd-logd\.elf"',
        r'"\$ABSD_LINK_DRIVER" copy ".*/fixture_import" ".*/fixture-import\.elf"',
        r'"\$ABSD_LINK_DRIVER" copy ".*/release/\$command" ".*/commands/\$command"',
        r'"\$ABSD_LINK_DRIVER" copy ".*/maintenance-inspector" ".*/maintenance-inspector\.elf"',
        r'"\$ABSD_LINK_DRIVER" copy ".*/absd_sh" ".*/commands/absd-sh"',
        r'"\$ABSD_LINK_DRIVER" copy ".*/commands/absd-sh" ".*/commands/sh"',
        r'"\$ABSD_LINK_DRIVER" copy ".*/commands/alibi" ".*/commands/why"',
    ],
    "build-ssh.sh": [
        r'link_driver=\$root/scripts/base_link\.py',
        r'"\$link_driver" copy "\$dir/\$bin" "\$root/\$elf"',
        r'"\$link_driver" copy "\$root/absd-sftp\.elf" "\$root/commands/absd-sftp"',
    ],
    "build-ports.sh": [
        r'link_driver=\$root/scripts/base_link\.py',
        r'"\$link_driver" copy ".*/\$bin" "\$partial/\$bin"',
    ],
    "install-userland-ports.sh": [
        r'python3 -I "\$root/scripts/base_link\.py" copy-c ',
    ],
    "build-native-tls-fixture.py": [
        r'link_driver = str\(ROOT / "scripts/base_link\.py"\)',
        r'\[link_driver, "copy", ',
    ],
}


def producer_gaps(name, text):
    return [pattern for pattern in PRODUCERS[name] if not re.search(pattern, text)]


class ProducerPublicationTests(unittest.TestCase):
    def test_selected_worker_and_file_server_publish_link_records(self):
        # Run the real copy helper with the real link driver and one
        # synthetic producer. The caller selects the destination names.
        script = (SCRIPTS / "build-ssh.sh").read_text()
        copy = script[script.index("copy_out() {"):script.index("\n# build FEATURES")]
        with tempfile.TemporaryDirectory() as directory:
            fx = Fixture(Path(directory))
            fx.publish()
            names = ("absd-served.elf", "absd-served-no-ssh.elf", "sshd.elf",
                     "absd-fsd.elf", "absd-fsd-no-ssh.elf")
            subprocess.run(
                ["sh", "-e", "-c", copy + '\nroot=$1; link_driver=$2; shift 2; copy_out "$@"',
                 "copy_out", str(fx.root), str(SCRIPTS / "base_link.py"),
                 str(fx.binary.parent), *(f"{fx.binary.name}:{name}" for name in names)],
                check=True, capture_output=True, text=True,
            )
            for name in names:
                with self.subTest(name=name):
                    fx.binary = fx.root / name
                    fx.admit()

    def test_every_base_producer_keeps_its_copy_steps(self):
        for name in PRODUCERS:
            with self.subTest(producer=name):
                self.assertEqual(producer_gaps(name, (SCRIPTS / name).read_text()), [])

    def test_dropping_any_copy_step_is_detected(self):
        for name, patterns in PRODUCERS.items():
            text = (SCRIPTS / name).read_text()
            for pattern in patterns:
                with self.subTest(producer=name, step=pattern):
                    kept = [line for line in text.splitlines() if not re.search(pattern, line)]
                    self.assertLess(len(kept), len(text.splitlines()), "pattern matched no line")
                    self.assertEqual(producer_gaps(name, "\n".join(kept)), [pattern])


if __name__ == "__main__":
    unittest.main()
