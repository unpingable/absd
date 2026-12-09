#!/usr/bin/env python3
"""Controls for the linked-kernel fixed-frame metadata gate."""

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


CHECK = Path(__file__).resolve().parent / "check-kernel-stack-frames.py"
ALLOWLIST = Path(__file__).resolve().parents[1] / "budgets/kernel-stack-frame-allowlist.tsv"
HANDLE_ERROR = "<absd_kernel::handle::HandleError as core::fmt::Debug>::fmt"
HANDLE_RAW = (
    "_RNvXsF_NtCs2QAjmDViTPL_11absd_kernel6handleNtB5_11HandleError"
    "NtNtCsc36rpYXAlPq_4core3fmt5Debug3fmt"
)
PRECONDITION_RAW = (
    "_RNvNvNtCsc36rpYXAlPq_4core4hint21unreachable_unchecked18precondition_check"
)
ATTACH_RAW = (
    "_RINvNtCs2QAjmDViTPL_11absd_kernel17staged_attachment21attach_with_receivers"
    "NCNvNtNtCs40c1yw4tDlP_11absd_kernel5sched6staged6attachs0_0NCB1d_s1_0EB1j_"
    ".llvm.14690182102199532584"
)
RUSTC_HASH = "88d9e12ae178fab0fb5cc050a94da85685d449ea"


def encode_uleb(value):
    encoded = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        encoded.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(encoded)


def document(frames, functions=None):
    if functions is None:
        functions = sorted({name for names, *_ in frames for name in names})
    symbols = [
        function if isinstance(function, tuple) else (function, address)
        for address, function in enumerate(functions, 1)
    ]
    entries = []
    data = bytearray()
    used = set()
    for frame in frames:
        names, size, *explicit_address = frame
        if explicit_address:
            address, = explicit_address
        else:
            matches = [
                candidate
                for candidate in sorted({address for _, address in symbols})
                if candidate not in used
                and all(any(name == wanted and address == candidate
                            for name, address in symbols) for wanted in names)
            ]
            if not matches:
                raise ValueError(f"unmatched fixture record: {frame!r}")
            address = matches[0]
        used.add(address)
        entries.append({"Entry": {"Functions": list(names), "Size": size}})
        data += address.to_bytes(8, "little") + encode_uleb(size)
    return [{
        "FileSummary": {"Format": "elf64-x86-64"},
        "ElfHeader": {"Type": "Executable (0x2)"},
        "Sections": [{
            "Section": {
                "Name": {"Name": ".stack_sizes", "Value": 156},
                "Offset": 0,
                "Size": len(data),
                "SectionData": {"Offset": 0, "Bytes": list(data)},
            },
        }],
        "Symbols": [
            {
                "Symbol": {
                    "Binding": {"Name": "Local", "Value": 0},
                    "Name": {"Name": name, "Value": 0},
                    "Other": {"Flags": [], "Value": 0},
                    "Value": address,
                    "Type": {"Name": "Function", "Value": 2},
                    "Size": 1,
                    "Section": {"Name": ".text", "Value": 1},
                }
            }
            for name, address in symbols
        ],
        "StackSizes": entries,
    }]


def dwarf_output(units):
    banner = "/proc/self/fd/7:\tfile format elf64-x86-64"
    aranges = [banner, ".debug_aranges contents:"]
    info = [banner, ".debug_info contents:"]
    for index, (start, end, name, comp_dir) in enumerate(units):
        offset = index * 0x100
        aranges.extend([
            f"Address Range Header: length = 0x0000002c, format = DWARF32, "
            f"version = 0x0002, cu_offset = 0x{offset:08x}, addr_size = 0x08, seg_size = 0x00",
            f"[0x{start:016x}, 0x{end:016x})",
        ])
        info.extend([
            f"0x{offset:08x}: Compile Unit: length = 0x000000f0, format = DWARF32, "
            f"version = 0x0004, abbr_offset = 0x{0x101d5 if index % 2 else 0:04x}, addr_size = 0x08 "
            f"(next unit at 0x{offset + 0xf4:08x})",
            f"0x{offset + 0xb:08x}: DW_TAG_compile_unit",
            '              DW_AT_producer\t("clang LLVM (rustc test fixture)")',
            "              DW_AT_language\t(DW_LANG_Rust)",
            f"              DW_AT_name\t({json.dumps(name)})",
            f"              DW_AT_comp_dir\t({json.dumps(comp_dir)})",
            "              DW_AT_stmt_list\t(0x00000000)",
        ])
        if index % 2:
            info.extend([
                "              DW_AT_ranges\t(0x00001f10",
                f"                 [0x{start:016x}, 0x{start:016x})",
                f"                 [0x{start:016x}, 0x{start + 1:016x})",
                f"                 [0x{start + 1:016x}, 0x{end:016x}))",
            ])
        else:
            info.extend([
                f"              DW_AT_low_pc\t(0x{start:016x})",
                f"              DW_AT_high_pc\t(0x{end:016x})",
            ])
        info.append("")
    return {
        "--debug-aranges": "\n".join(aranges) + "\n",
        "--debug-info": "\n".join(info) + "\n",
    }


class Gate(unittest.TestCase):
    def run_gate(self, result, allowlist=ALLOWLIST, extra=(), raw_result=None, dwarf=None):
        if raw_result is None:
            raw_result = result
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-gate-") as work:
            work = Path(work)
            readobj = work / "llvm-readobj"
            readobj.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                f"result = {result!r} if '--demangle' in sys.argv else {raw_result!r}\n"
                "print(json.dumps(result))\n",
                encoding="utf-8",
            )
            readobj.chmod(readobj.stat().st_mode | stat.S_IXUSR)
            dwarfdump = work / "llvm-dwarfdump-18"
            outputs = dwarf_output([]) if dwarf is None else dwarf
            dwarfdump.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                f"outputs = {outputs!r}\n"
                "for option, output in outputs.items():\n"
                "    if option in sys.argv:\n"
                "        print(output, end='')\n"
                "        break\n"
                "else:\n"
                "    raise SystemExit(2)\n",
                encoding="utf-8",
            )
            dwarfdump.chmod(dwarfdump.stat().st_mode | stat.S_IXUSR)
            sections = raw_result[0]["Sections"]
            payload = bytes(sections[0]["Section"]["SectionData"]["Bytes"]) if sections else b""
            (work / "kernel").write_bytes(payload)
            return subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(CHECK),
                    "--readobj",
                    str(readobj),
                    "--allowlist",
                    str(allowlist),
                    "--elf",
                    str(work / "kernel"),
                    *extra,
                ],
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "LC_ALL": "C",
                    "PATH": str(work) + os.pathsep + os.environ.get("PATH", ""),
                },
            )

    def assert_pass(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("KERNEL STACK FRAMES PASS limit=4096", result.stdout)

    def assert_fail(self, result, *needles):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("KERNEL STACK FRAMES FAIL", result.stdout + result.stderr)
        for needle in needles:
            self.assertIn(needle, result.stdout + result.stderr)

    def test_the_4kib_boundary_and_a_large_frame(self):
        self.assert_pass(self.run_gate(document([
            (["kernel_main"], 0),
            (["absd_kernel::fits"], 4096),
        ])))
        self.assert_fail(
            self.run_gate(document([
                (["kernel_main"], 0),
                (["absd_kernel::planted"], 24 * 1024),
            ])),
            "absd_kernel::planted: 24576 bytes exceeds 4096 bytes",
        )

    def test_an_exact_exception_enforces_its_own_ceiling_and_reason(self):
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-allow-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(
                f"{HANDLE_RAW}\t5000\tBounded test fixture on the boot stack.\n",
                encoding="utf-8",
            )
            self.assert_pass(self.run_gate(document([
                (["kernel_main"], 0),
                ([HANDLE_RAW], 5000),
            ]), allow))
            self.assert_fail(
                self.run_gate(document([
                    (["kernel_main"], 0),
                    ([HANDLE_RAW], 5001),
                ]), allow),
                "exceeds 5000 bytes (Bounded test fixture on the boot stack.)",
            )

    def test_llvm_local_aliases_need_their_exact_named_exception(self):
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-alias-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(
                f"{HANDLE_RAW}.llvm.123\t5000\tBounded alias fixture.\n",
                encoding="utf-8",
            )
            self.assert_pass(self.run_gate(document([
                (["kernel_main"], 0),
                ([HANDLE_RAW + ".llvm.123"], 5000),
            ]), allow))

    def test_missing_kernel_and_unexpected_function_metadata_fail(self):
        self.assert_fail(self.run_gate(document([])), "frame records")
        self.assert_fail(
            self.run_gate(document(
                [(["kernel_main"], 0)],
                functions=["kernel_main", "absd_kernel::unmeasured"],
            )),
            "missing stack records for: absd_kernel::unmeasured",
        )

    def test_each_linked_address_needs_its_own_frame_record(self):
        functions = [
            ("kernel_main", 0x1000),
            (HANDLE_RAW, 0x1050a0),
            (HANDLE_RAW, 0x19ab30),
            (HANDLE_RAW, 0x1d76f0),
        ]
        raw = document([
            (["kernel_main"], 0, 0x1000),
            ([HANDLE_RAW], 0, 0x1050a0),
            ([HANDLE_RAW], 0, 0x19ab30),
        ], functions)
        demangled = document([
            (["kernel_main"], 0, 0x1000),
            ([HANDLE_ERROR], 0, 0x1050a0),
            ([HANDLE_ERROR], 0, 0x19ab30),
        ], [(HANDLE_ERROR if name == HANDLE_RAW else name, address)
            for name, address in functions])
        self.assert_fail(
            self.run_gate(demangled, raw_result=raw),
            f"missing stack records for: {HANDLE_RAW}@0x1d76f0",
        )

    def test_an_exception_does_not_cover_another_raw_identity_with_the_same_demangled_name(self):
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-shared-allow-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(
                f"{HANDLE_RAW}\t5000\tOnly the reviewed implementation may use this.\n",
                encoding="utf-8",
            )
            demangled = document(
                [(["kernel_main"], 0), (["shared::formatter"], 5000),
                 (["shared::formatter"], 5000)],
                functions=["kernel_main", "shared::formatter", "shared::formatter"],
            )
            raw = document(
                [(["kernel_main"], 0), ([HANDLE_RAW], 5000),
                 ([ATTACH_RAW], 5000)],
                functions=["kernel_main", HANDLE_RAW, ATTACH_RAW],
            )
            self.assert_fail(
                self.run_gate(demangled, allow, raw_result=raw),
                "shared::formatter: 5000 bytes exceeds 4096 bytes (default)",
            )

    def test_llvm_suffixes_do_not_share_an_exception_across_addresses(self):
        suffix = ".llvm.10990936472079146015"
        raw = document([
            (["kernel_main"], 0, 0x1000),
            ([HANDLE_RAW], 5000, 0x1050a0),
            ([HANDLE_RAW + suffix], 5000, 0x127830),
        ], [
            ("kernel_main", 0x1000),
            (HANDLE_RAW, 0x1050a0),
            (HANDLE_RAW + suffix, 0x127830),
        ])
        demangled = document([
            (["kernel_main"], 0, 0x1000),
            ([HANDLE_ERROR], 5000, 0x1050a0),
            ([f"{HANDLE_ERROR} ({suffix})"], 5000, 0x127830),
        ], [
            ("kernel_main", 0x1000),
            (HANDLE_ERROR, 0x1050a0),
            (f"{HANDLE_ERROR} ({suffix})", 0x127830),
        ])
        for exception in (HANDLE_RAW,):
            with self.subTest(exception=exception), tempfile.TemporaryDirectory(
                prefix="absd-stack-frame-suffix-"
            ) as work:
                allow = Path(work) / "allow.tsv"
                allow.write_text(
                    f"{exception}\t5000\tOnly this exact identity is reviewed.\n",
                    encoding="utf-8",
                )
                self.assert_fail(
                    self.run_gate(demangled, allow, raw_result=raw),
                    "0x127830",
                    "5000 bytes exceeds 4096 bytes (default)",
                )

    def test_explicit_addresses_disambiguate_llvm_aliases(self):
        suffix = ".llvm.10990936472079146015"
        result = document([
            (["kernel_main"], 0, 0x1000),
            ([HANDLE_RAW], 5000, 0x1050a0),
            ([HANDLE_RAW + suffix], 5000, 0x127830),
        ], [
            ("kernel_main", 0x1000),
            (HANDLE_RAW, 0x1050a0),
            (HANDLE_RAW + suffix, 0x127830),
        ])
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-addresses-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(
                f"{HANDLE_RAW}@0x1050a0\t5000\tReviewed HandleError implementation.\n"
                f"{HANDLE_RAW + suffix}@0x127830\t5000\tReviewed HandleError alias.\n",
                encoding="utf-8",
            )
            self.assert_pass(self.run_gate(result, allow))

    def test_an_address_alone_cannot_transfer_an_exception_to_another_symbol(self):
        result = document([
            (["kernel_main"], 0, 0x1000),
            (["absd_kernel::unrelated"], 6312, 0x107e30),
        ], [
            ("kernel_main", 0x1000),
            ("absd_kernel::unrelated", 0x107e30),
        ])
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-substituted-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(
                "@0x107e30,0x16e3e0\t6312\tReviewed attach_with_receivers aliases.\n",
                encoding="utf-8",
            )
            self.assert_fail(self.run_gate(result, allow), "allow.tsv:")

    def test_a_disambiguated_raw_exception_requires_the_same_symbol_at_the_address(self):
        result = document([
            (["kernel_main"], 0, 0x1000),
            (["absd_kernel::unrelated"], 6312, 0x107e30),
        ], [
            ("kernel_main", 0x1000),
            ("absd_kernel::unrelated", 0x107e30),
        ])
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-identity-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(
                f"{ATTACH_RAW}@0x107e30\t6312\tOnly this exact attachment alias.\n",
                encoding="utf-8",
            )
            self.assert_fail(
                self.run_gate(result, allow),
                "0x107e30",
                "6312 bytes exceeds 4096 bytes (default)",
            )

    def test_a_frame_record_cannot_hide_an_unreviewed_symbol_alias(self):
        other_raw = "_RNvNtCs2QAjmDViTPL_11absd_kernel9unrelated"
        other_name = "absd_kernel::unrelated"
        demangled = document([
            (["kernel_main"], 0, 0x1000),
            (["absd_kernel::staged_attachment::attach_with_receivers"], 6312, 0x107e30),
        ], [
            ("kernel_main", 0x1000),
            ("absd_kernel::staged_attachment::attach_with_receivers", 0x107e30),
            (other_name, 0x107e30),
        ])
        raw = document([
            (["kernel_main"], 0, 0x1000),
            ([ATTACH_RAW], 6312, 0x107e30),
        ], [
            ("kernel_main", 0x1000),
            (ATTACH_RAW, 0x107e30),
            (other_raw, 0x107e30),
        ])
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-hidden-alias-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(
                f"{ATTACH_RAW}@0x107e30\t6312\tOnly the reviewed attachment alias.\n",
                encoding="utf-8",
            )
            self.assert_fail(
                self.run_gate(demangled, allow, raw_result=raw),
                "frame records do not identify the linked kernel functions",
            )

    def test_a_zero_sized_function_alias_cannot_hide_behind_an_allowed_alias(self):
        other_raw = "_RNvNtCs2QAjmDViTPL_11absd_kernel9unrelated"
        other_name = "absd_kernel::unrelated"
        demangled = document([
            (["kernel_main"], 0, 0x1000),
            (["absd_kernel::staged_attachment::attach_with_receivers"], 6312, 0x107e30),
        ], [
            ("kernel_main", 0x1000),
            ("absd_kernel::staged_attachment::attach_with_receivers", 0x107e30),
            (other_name, 0x107e30),
        ])
        raw = document([
            (["kernel_main"], 0, 0x1000),
            ([ATTACH_RAW], 6312, 0x107e30),
        ], [
            ("kernel_main", 0x1000),
            (ATTACH_RAW, 0x107e30),
            (other_raw, 0x107e30),
        ])
        demangled[0]["Symbols"][2]["Symbol"]["Size"] = 0
        raw[0]["Symbols"][2]["Symbol"]["Size"] = 0
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-zero-alias-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(
                f"{ATTACH_RAW}@0x107e30\t6312\tOnly the reviewed attachment alias.\n",
                encoding="utf-8",
            )
            self.assert_fail(
                self.run_gate(demangled, allow, raw_result=raw),
                "frame records do not identify the linked kernel functions",
            )

    def test_an_unmangled_or_invalid_allowlist_key_cannot_raise_a_ceiling(self):
        for key in ("kernel_main", "_Rbad"):
            with self.subTest(key=key), tempfile.TemporaryDirectory(
                prefix="absd-stack-frame-unmangled-"
            ) as work:
                allow = Path(work) / "allow.tsv"
                allow.write_text(
                    f"{key}\t5000\tAn invalid key must not grant this exception.\n",
                    encoding="utf-8",
                )
                result = document([([key], 5000)]) if key == "kernel_main" else document([
                    (["kernel_main"], 0, 0x1000),
                    ([key], 5000, 0x2000),
                ], [("kernel_main", 0x1000), (key, 0x2000)])
                self.assert_fail(
                    self.run_gate(result, allow),
                    "allowlist key is not a supported mangled Rust symbol",
                )

    def test_legacy_mangled_allowlist_keys_still_work(self):
        legacy = "_ZN4main17h0123456789abcdefE"
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-legacy-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(f"{legacy}\t5000\tReviewed legacy mangled fixture.\n", encoding="utf-8")
            self.assert_pass(self.run_gate(document([
                (["kernel_main"], 0, 0x1000),
                ([legacy], 5000, 0x2000),
            ], [("kernel_main", 0x1000), (legacy, 0x2000)]), allow))
            allow.write_text("_ZN4main17h0E\t5000\tInvalid component length.\n", encoding="utf-8")
            self.assert_fail(
                self.run_gate(document([(["kernel_main"], 0)]), allow),
                "allowlist key is not a supported mangled Rust symbol",
            )

    def test_a_unique_demangled_allowlist_key_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-demangled-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(
                "absd_kernel::bounded\t5000\tA demangled name is not the reviewed identity.\n",
                encoding="utf-8",
            )
            demangled = document([
                (["kernel_main"], 0, 0x1000),
                (["absd_kernel::bounded"], 5000, 0x2000),
            ], [("kernel_main", 0x1000), ("absd_kernel::bounded", 0x2000)])
            raw = document([
                (["kernel_main"], 0, 0x1000),
                (["raw_bounded"], 5000, 0x2000),
            ], [("kernel_main", 0x1000), ("raw_bounded", 0x2000)])
            self.assert_fail(
                self.run_gate(demangled, allow, raw_result=raw),
                "allowlist key is not a supported mangled Rust symbol",
            )

    def test_an_address_disambiguator_does_not_follow_the_raw_name_elsewhere(self):
        result = document([
            (["kernel_main"], 0, 0x1000),
            ([ATTACH_RAW], 6312, 0x2000),
        ], [
            ("kernel_main", 0x1000),
            (ATTACH_RAW, 0x2000),
        ])
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-wrong-address-") as work:
            allow = Path(work) / "allow.tsv"
            allow.write_text(
                f"{ATTACH_RAW}@0x107e30\t6312\tOnly the reviewed address.\n",
                encoding="utf-8",
            )
            self.assert_fail(
                self.run_gate(result, allow),
                "0x2000",
                "6312 bytes exceeds 4096 bytes (default)",
            )

    def test_precompiled_sysroot_cus_may_be_unmeasured(self):
        functions = [
            ("kernel_main", 0x1000),
            ("core::fmt::write", 0x2000),
            ("__udivti3", 0x3000),
        ]
        demangled = document([(["kernel_main"], 0, 0x1000)], functions=functions)
        raw = document(
            [(["kernel_main"], 0, 0x1000)],
            functions=[
                ("kernel_main", 0x1000),
                ("_RNvNtCsc36rpYXAlPq_4core3fmt5write", 0x2000),
                ("__udivti3", 0x3000),
            ],
        )
        dwarf = dwarf_output([
            (0x2000, 0x2100, f"/rustc/{RUSTC_HASH}/library/core/src/lib.rs", "/"),
            (
                0x3000,
                0x3100,
                f"/rustc/{RUSTC_HASH}/library/compiler-builtins/compiler-builtins/src/lib.rs",
                "/",
            ),
        ])
        self.assert_pass(self.run_gate(demangled, raw_result=raw, dwarf=dwarf))

    def test_workspace_core_copies_need_records_even_without_workspace_name_text(self):
        for omitted in (0x140690, 0x181300):
            with self.subTest(omitted=hex(omitted)):
                retained = 0x181300 if omitted == 0x140690 else 0x140690
                demangled = document([
                    (["kernel_main"], 0, 0x1000),
                    (["core::hint::unreachable_unchecked::precondition_check"], 8, retained),
                ], [
                    ("kernel_main", 0x1000),
                    ("core::hint::unreachable_unchecked::precondition_check", 0x140690),
                    ("core::hint::unreachable_unchecked::precondition_check", 0x181300),
                ])
                raw = document([
                    (["kernel_main"], 0, 0x1000),
                    ([PRECONDITION_RAW], 8, retained),
                ], [
                    ("kernel_main", 0x1000),
                    (PRECONDITION_RAW, 0x140690),
                    (PRECONDITION_RAW, 0x181300),
                ])
                dwarf = dwarf_output([
                    (0x140690, 0x1406ab, "src/main.rs", "/absd/kernel"),
                    (0x181300, 0x18131b, "src/main.rs", "/absd/kernel"),
                ])
                self.assert_fail(
                    self.run_gate(demangled, raw_result=raw, dwarf=dwarf),
                    f"missing stack records for: {PRECONDITION_RAW}@0x{omitted:x}",
                )

    def test_sysroot_exemption_requires_a_unique_normalized_library_path(self):
        raw_name = "_RNvNtCsc36rpYXAlPq_4core3fmt5write"
        raw = document(
            [(["kernel_main"], 0, 0x1000)],
            functions=[("kernel_main", 0x1000), (raw_name, 0x2000)],
        )
        demangled = document(
            [(["kernel_main"], 0, 0x1000)],
            functions=[("kernel_main", 0x1000), ("core::fmt::write", 0x2000)],
        )
        sysroot = (0x2000, 0x2100, f"/rustc/{RUSTC_HASH}/library/core/src/lib.rs", "/")
        variants = [
            [sysroot, (0x2000, 0x2100, "src/main.rs", "/absd/kernel")],
            [(0x2000, 0x2100, f"/rustc/{RUSTC_HASH}/library-evil/core.rs", "/")],
            [(0x2000, 0x2100, f"/rustc/{RUSTC_HASH}/library/../main.rs", "/")],
        ]
        for units in variants:
            with self.subTest(units=units):
                self.assert_fail(
                    self.run_gate(demangled, raw_result=raw, dwarf=dwarf_output(units)),
                    f"missing stack records for: {raw_name}@0x2000",
                )

    def test_an_unrecognized_aranges_header_cannot_reuse_the_previous_unit(self):
        raw_name = "_RNvNtCsc36rpYXAlPq_4core3fmt5write"
        raw = document(
            [(["kernel_main"], 0, 0x1000)],
            functions=[("kernel_main", 0x1000), (raw_name, 0x2000)],
        )
        demangled = document(
            [(["kernel_main"], 0, 0x1000)],
            functions=[("kernel_main", 0x1000), ("core::fmt::write", 0x2000)],
        )
        dwarf = dwarf_output([
            (0x3000, 0x3100, f"/rustc/{RUSTC_HASH}/library/core/src/lib.rs", "/"),
            (0x2000, 0x2100, "src/main.rs", "/absd/kernel"),
        ])
        first = dwarf["--debug-aranges"].index("addr_size = 0x08")
        second = dwarf["--debug-aranges"].index("addr_size = 0x08", first + 1)
        dwarf["--debug-aranges"] = (
            dwarf["--debug-aranges"][:second]
            + "addr_size = 0x04"
            + dwarf["--debug-aranges"][second + len("addr_size = 0x08"):]
        )
        self.assert_fail(
            self.run_gate(demangled, raw_result=raw, dwarf=dwarf),
            "unsupported DWARF address-range header",
        )

    def test_an_unrecognized_dwarf_attribute_fails_closed(self):
        raw_name = "_RNvNtCsc36rpYXAlPq_4core3fmt5write"
        raw = document(
            [(["kernel_main"], 0, 0x1000)],
            functions=[("kernel_main", 0x1000), (raw_name, 0x2000)],
        )
        demangled = document(
            [(["kernel_main"], 0, 0x1000)],
            functions=[("kernel_main", 0x1000), ("core::fmt::write", 0x2000)],
        )
        dwarf = dwarf_output([
            (0x2000, 0x2100, f"/rustc/{RUSTC_HASH}/library/core/src/lib.rs", "/"),
        ])
        dwarf["--debug-info"] = dwarf["--debug-info"].replace(
            '              DW_AT_name\t(',
            '              DW_AT_unknown\t(0x00000000)\n              DW_AT_name\t(',
            1,
        )
        self.assert_fail(
            self.run_gate(demangled, raw_result=raw, dwarf=dwarf),
            "unsupported DWARF compile-unit attribute",
        )

    def test_sysroot_provenance_does_not_relax_a_measured_frame(self):
        raw_name = "_RNvNtCsc36rpYXAlPq_4core3fmt5write"
        result = document([
            (["kernel_main"], 0, 0x1000),
            ([raw_name], 5000, 0x2000),
        ], [("kernel_main", 0x1000), (raw_name, 0x2000)])
        dwarf = dwarf_output([
            (0x2000, 0x2100, f"/rustc/{RUSTC_HASH}/library/core/src/lib.rs", "/"),
        ])
        self.assert_fail(
            self.run_gate(result, dwarf=dwarf),
            "5000 bytes exceeds 4096 bytes (default)",
        )

    def test_workspace_instantiated_sysroot_generics_are_not_exempt(self):
        demangled = document(
            [(["kernel_main"], 0)],
            functions=["kernel_main", "<&bool as core::fmt::Debug>::fmt"],
        )
        raw_name = (
            "_RNvXs1g_NtCsc36rpYXAlPq_4core3fmtRbNtB6_5Debug3fmt"
            "Cs40c1yw4tDlP_11absd_kernel"
        )
        raw = document(
            [(["kernel_main"], 0)],
            functions=["kernel_main", raw_name],
        )
        self.assert_fail(
            self.run_gate(demangled, raw_result=raw),
            f"missing stack records for: {raw_name}",
        )

    def test_backreferenced_workspace_instantiation_is_not_precompiled_core(self):
        raw_name = (
            "_RINvMNtCsc36rpYXAlPq_4core6optionINtB3_6OptionRShE8and_then"
            "mNvCs40c1yw4tDlP_11absd_kernel11decimal_u32EBY_"
        )
        demangled_name = (
            "<core::option::Option<&[u8]>>::and_then::<u32, absd_kernel::decimal_u32>"
        )
        raw = document(
            [(["kernel_main"], 0, 0x1000)],
            functions=[("kernel_main", 0x1000), (raw_name, 0x19c560)],
        )
        demangled = document(
            [(["kernel_main"], 0, 0x1000)],
            functions=[("kernel_main", 0x1000), (demangled_name, 0x19c560)],
        )
        self.assert_fail(
            self.run_gate(demangled, raw_result=raw),
            f"missing stack records for: {raw_name}@0x19c560",
        )

    def test_only_sized_text_functions_require_frame_records(self):
        result = document([(["kernel_main"], 0)])
        symbols = result[0]["Symbols"]
        unsized = json.loads(json.dumps(symbols[0]))
        unsized["Symbol"]["Name"]["Name"] = "assembly_label"
        unsized["Symbol"]["Value"] = 0x2000
        unsized["Symbol"]["Size"] = 0
        symbols.append(unsized)
        nontext = json.loads(json.dumps(symbols[0]))
        nontext["Symbol"]["Name"]["Name"] = "nontext_function"
        nontext["Symbol"]["Value"] = 0x3000
        nontext["Symbol"]["Section"]["Name"] = ".rodata"
        symbols.append(nontext)
        for address, (symbol_type, value) in enumerate((("None", 0), ("Object", 1)), 4):
            nonfunction = json.loads(json.dumps(symbols[0]))
            nonfunction["Symbol"]["Name"]["Name"] = f"sized_{symbol_type.lower()}"
            nonfunction["Symbol"]["Value"] = address * 0x1000
            nonfunction["Symbol"]["Type"] = {"Name": symbol_type, "Value": value}
            symbols.append(nonfunction)
        self.assert_pass(self.run_gate(result))

    def test_unrecognized_symbol_types_and_sizes_fail_closed(self):
        for field, value, reason in (
            ("Type", {"Name": "TLS", "Value": 6}, "unsupported ELF symbol type"),
            ("Size", -1, "invalid ELF symbol size"),
            ("Size", "0", "invalid ELF symbol size"),
        ):
            with self.subTest(field=field, value=value):
                result = document([(["kernel_main"], 0)])
                extra = json.loads(json.dumps(result[0]["Symbols"][0]))
                extra["Symbol"]["Name"]["Name"] = "unrecognized"
                extra["Symbol"]["Value"] = 0x2000
                extra["Symbol"][field] = value
                result[0]["Symbols"].append(extra)
                self.assert_fail(self.run_gate(result), reason)

    def test_malformed_records_and_wrong_formats_do_not_pass(self):
        malformed = document([(["kernel_main"], 0)])
        malformed[0]["StackSizes"][0]["Entry"]["Functions"] = []
        self.assert_fail(self.run_gate(malformed), "malformed or unnamed stack record")
        unrecognized = document([(["kernel_main"], 0)])
        unrecognized[0]["StackSizes"][0]["Entry"]["FutureField"] = 0
        self.assert_fail(self.run_gate(unrecognized), "unrecognized stack record")
        truncated = document([(["kernel_main"], 0)])
        truncated[0]["Sections"][0]["Section"]["Size"] += 1
        self.assert_fail(self.run_gate(truncated), "truncated .stack_sizes section")
        malformed_size = document([(["kernel_main"], 0)])
        section = malformed_size[0]["Sections"][0]["Section"]
        section["SectionData"]["Bytes"] = section["SectionData"]["Bytes"][:8] + [0x80]
        section["Size"] = 9
        self.assert_fail(self.run_gate(malformed_size), "malformed .stack_sizes size")
        wrong = document([(["kernel_main"], 0)])
        wrong[0]["FileSummary"]["Format"] = "elf64-littleaarch64"
        self.assert_fail(self.run_gate(wrong), "expected a linked x86-64 kernel executable")
        wrong = document([(["kernel_main"], 0)])
        wrong[0]["ElfHeader"]["Type"] = "Relocatable (0x1)"
        self.assert_fail(self.run_gate(wrong), "expected a linked x86-64 kernel executable")
        missing = document([(["kernel_main"], 0)])
        missing[0]["Sections"] = []
        self.assert_fail(self.run_gate(missing), "expected one .stack_sizes section")
        inconsistent = document([(["kernel_main"], 0)])
        inconsistent[0]["StackSizes"] = []
        self.assert_fail(self.run_gate(inconsistent), "stack record inventories differ")
        demangled = document([(["kernel_main"], 0)])
        raw = document([(["kernel_main"], 0)])
        demangled[0]["Symbols"][0]["Symbol"]["Size"] = 2
        self.assert_fail(
            self.run_gate(demangled, raw_result=raw),
            "raw and demangled symbol inventories differ",
        )

    def test_a_failed_dwarf_reader_cannot_exempt_a_missing_record(self):
        raw_name = "_RNvNtCsc36rpYXAlPq_4core3fmt5write"
        result = document(
            [(["kernel_main"], 0, 0x1000)],
            functions=[("kernel_main", 0x1000), (raw_name, 0x2000)],
        )
        self.assert_fail(
            self.run_gate(result, extra=("--dwarfdump", "/bin/false")),
            "returned non-zero exit status",
        )

    def test_allowlist_syntax_duplicates_and_default_sized_exceptions_fail(self):
        for text in (
            "missing-fields\n",
            "absd_kernel::same\t5000\tfirst\nabsd_kernel::same\t6000\tsecond\n",
            "absd_kernel::small\t4096\tno exception needed\n",
            "absd_kernel::bad\tNaN\tnot a byte ceiling\n",
            "@0x1000\t5000\taddress without raw identity\n",
            "raw@not-an-address\t5000\tbad disambiguator\n",
            "raw@0x1000,0x1000\t5000\tduplicate disambiguator\n",
            "raw@0x1000\t5000\tfirst\nraw@0x2000\t6000\tduplicate raw identity\n",
        ):
            with self.subTest(text=text), tempfile.TemporaryDirectory(
                prefix="absd-stack-frame-bad-allow-"
            ) as work:
                allow = Path(work) / "allow.tsv"
                allow.write_text(text, encoding="utf-8")
                self.assert_fail(
                    self.run_gate(document([(["kernel_main"], 0)]), allow),
                    "allow.tsv:",
                )

    def test_build_mode_selects_the_cargo_image_and_enables_metadata(self):
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-build-") as work:
            work = Path(work)
            fixture = document([(["kernel_main"], 0)])
            payload = bytes(fixture[0]["Sections"][0]["Section"]["SectionData"]["Bytes"])
            cargo = work / "cargo"
            cargo.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, sys\n"
                "target = pathlib.Path(sys.argv[sys.argv.index('--target-dir') + 1])\n"
                "elf = target / 'debug' / 'absd-kernel'\n"
                "elf.parent.mkdir(parents=True, exist_ok=True)\n"
                f"elf.write_bytes({payload!r})\n"
                "manifest = pathlib.Path.cwd() / 'Cargo.toml'\n"
                "print(json.dumps({'reason': 'compiler-artifact', 'executable': str(elf), "
                "'manifest_path': str(manifest), 'target': {'name': 'absd-kernel', 'kind': ['bin']}}))\n"
                "print(json.dumps({'reason': 'build-script-executed', "
                "'package_id': 'path+file:///workspace#absd-kernel@0.1.0', "
                "'linked_libs': [], 'linked_paths': [], 'cfgs': [], 'env': [], "
                "'out_dir': str(target / 'debug' / 'build' / 'absd-kernel' / 'out')}))\n"
                "print(json.dumps({'reason': 'build-finished', 'success': True}))\n"
                "pathlib.Path(os.environ['STACK_FRAME_FLAGS']).write_text("
                "os.environ.get('CARGO_ENCODED_RUSTFLAGS', '') + '\\n' + "
                "os.environ.get('RUSTC_BOOTSTRAP', ''), encoding='utf-8')\n",
                encoding="utf-8",
            )
            cargo.chmod(cargo.stat().st_mode | stat.S_IXUSR)
            readobj = work / "readobj"
            readobj.write_text(
                "#!/usr/bin/env python3\n"
                "import json\n"
                f"print(json.dumps({fixture!r}))\n",
                encoding="utf-8",
            )
            readobj.chmod(readobj.stat().st_mode | stat.S_IXUSR)
            flags = work / "flags"
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(CHECK),
                    "--readobj",
                    str(readobj),
                    "--allowlist",
                    str(ALLOWLIST),
                    "--",
                    str(cargo),
                    "rustc",
                    "--bin",
                    "absd-kernel",
                    "--",
                    "-C",
                    "relocation-model=static",
                ],
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "CARGO_TARGET_DIR": str(work / "target"),
                    "CARGO_ENCODED_RUSTFLAGS": "-Copt-level=1\x1f-Cdebuginfo=2",
                    "STACK_FRAME_FLAGS": str(flags),
                },
            )
            self.assert_pass(result)
            self.assertIn("KERNEL STACK FRAMES PASS", result.stdout)
            self.assertEqual(
                flags.read_text(encoding="utf-8"),
                "-Copt-level=1\x1f-Cdebuginfo=2\x1f-Zemit-stack-sizes\n1",
            )

    def test_build_mode_rejects_an_unrecognized_cargo_record(self):
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-cargo-record-") as work:
            work = Path(work)
            fixture = document([(["kernel_main"], 0)])
            payload = bytes(fixture[0]["Sections"][0]["Section"]["SectionData"]["Bytes"])
            cargo = work / "cargo"
            cargo.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "target = pathlib.Path(sys.argv[sys.argv.index('--target-dir') + 1])\n"
                "elf = target / 'debug' / 'absd-kernel'\n"
                "elf.parent.mkdir(parents=True, exist_ok=True)\n"
                f"elf.write_bytes({payload!r})\n"
                "manifest = pathlib.Path.cwd() / 'Cargo.toml'\n"
                "print(json.dumps({'reason': 'compiler-artifact', 'executable': str(elf), "
                "'manifest_path': str(manifest), 'target': {'name': 'absd-kernel', 'kind': ['bin']}}))\n"
                "print(json.dumps({'reason': 'unrecognized-future-record'}))\n"
                "print(json.dumps({'reason': 'build-finished', 'success': True}))\n",
                encoding="utf-8",
            )
            cargo.chmod(cargo.stat().st_mode | stat.S_IXUSR)
            readobj = work / "readobj"
            readobj.write_text(
                "#!/usr/bin/env python3\n"
                "import json\n"
                f"print(json.dumps({fixture!r}))\n",
                encoding="utf-8",
            )
            readobj.chmod(readobj.stat().st_mode | stat.S_IXUSR)
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(CHECK),
                    "--readobj",
                    str(readobj),
                    "--allowlist",
                    str(ALLOWLIST),
                    "--",
                    str(cargo),
                    "rustc",
                    "--bin",
                    "absd-kernel",
                    "--",
                ],
                capture_output=True,
                text=True,
                env={**os.environ, "CARGO_TARGET_DIR": str(work / "target")},
            )
            self.assert_fail(result, "unrecognized Cargo record")

    def test_build_mode_rejects_a_malformed_build_script_executed_record(self):
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-build-script-") as work:
            work = Path(work)
            fixture = document([(["kernel_main"], 0)])
            payload = bytes(fixture[0]["Sections"][0]["Section"]["SectionData"]["Bytes"])
            cargo = work / "cargo"
            cargo.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "target = pathlib.Path(sys.argv[sys.argv.index('--target-dir') + 1])\n"
                "elf = target / 'debug' / 'absd-kernel'\n"
                "elf.parent.mkdir(parents=True, exist_ok=True)\n"
                f"elf.write_bytes({payload!r})\n"
                "manifest = pathlib.Path.cwd() / 'Cargo.toml'\n"
                "print(json.dumps({'reason': 'compiler-artifact', 'executable': str(elf), "
                "'manifest_path': str(manifest), 'target': {'name': 'absd-kernel', 'kind': ['bin']}}))\n"
                "print(json.dumps({'reason': 'build-script-executed', 'package_id': 7, "
                "'linked_libs': [], 'linked_paths': [], 'cfgs': [], 'env': [], "
                "'out_dir': str(target / 'debug' / 'build' / 'absd-kernel' / 'out')}))\n"
                "print(json.dumps({'reason': 'build-finished', 'success': True}))\n",
                encoding="utf-8",
            )
            cargo.chmod(cargo.stat().st_mode | stat.S_IXUSR)
            readobj = work / "readobj"
            readobj.write_text(
                "#!/usr/bin/env python3\n"
                "import json\n"
                f"print(json.dumps({fixture!r}))\n",
                encoding="utf-8",
            )
            readobj.chmod(readobj.stat().st_mode | stat.S_IXUSR)
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(CHECK),
                    "--readobj",
                    str(readobj),
                    "--allowlist",
                    str(ALLOWLIST),
                    "--",
                    str(cargo),
                    "rustc",
                    "--bin",
                    "absd-kernel",
                    "--",
                ],
                capture_output=True,
                text=True,
                env={**os.environ, "CARGO_TARGET_DIR": str(work / "target")},
            )
            self.assert_fail(result, "invalid Cargo build-script-executed record")

    def test_build_mode_rejects_a_safe_nonkernel_artifact(self):
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-foreign-artifact-") as work:
            work = Path(work)
            cargo = work / "cargo"
            cargo.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "target = pathlib.Path(sys.argv[sys.argv.index('--target-dir') + 1])\n"
                "elf = target / 'debug' / 'foreign'\n"
                "elf.parent.mkdir(parents=True, exist_ok=True)\n"
                "elf.write_bytes(b'safe foreign image')\n"
                "manifest = pathlib.Path.cwd() / 'Cargo.toml'\n"
                "print(json.dumps({'reason': 'compiler-artifact', 'executable': str(elf), "
                "'manifest_path': str(manifest), 'target': {'name': 'foreign', 'kind': ['bin']}}))\n"
                "print(json.dumps({'reason': 'build-finished', 'success': True}))\n",
                encoding="utf-8",
            )
            cargo.chmod(cargo.stat().st_mode | stat.S_IXUSR)
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(CHECK),
                    "--allowlist",
                    str(ALLOWLIST),
                    "--",
                    str(cargo),
                    "rustc",
                    "--bin",
                    "absd-kernel",
                    "--",
                ],
                capture_output=True,
                text=True,
                env={**os.environ, "CARGO_TARGET_DIR": str(work / "target")},
            )
            self.assert_fail(result, "did not select a unique kernel")

    def test_build_mode_measures_its_own_image_despite_shared_path_replacement(self):
        with tempfile.TemporaryDirectory(prefix="absd-stack-frame-replace-") as work:
            work = Path(work)
            original = document([
                (["kernel_main"], 0),
                (["absd_kernel::planted"], 24 * 1024),
            ])
            replacement = document([(["kernel_main"], 0)])
            original_payload = bytes(
                original[0]["Sections"][0]["Section"]["SectionData"]["Bytes"]
            )
            cargo = work / "cargo"
            cargo.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, sys\n"
                "target = pathlib.Path(sys.argv[sys.argv.index('--target-dir') + 1])\n"
                "elf = target / 'debug' / 'absd-kernel'\n"
                "elf.parent.mkdir(parents=True, exist_ok=True)\n"
                f"elf.write_bytes({original_payload!r})\n"
                "shared = pathlib.Path(os.environ['CARGO_TARGET_DIR']) / "
                "'stack-frames' / 'debug' / 'absd-kernel'\n"
                "shared.parent.mkdir(parents=True, exist_ok=True)\n"
                "replacement = shared.with_name('replacement')\n"
                "replacement.write_bytes(b'replacement')\n"
                "os.replace(replacement, shared)\n"
                "manifest = pathlib.Path.cwd() / 'Cargo.toml'\n"
                "print(json.dumps({'reason': 'compiler-artifact', 'executable': str(elf), "
                "'manifest_path': str(manifest), 'target': {'name': 'absd-kernel', 'kind': ['bin']}}))\n"
                "print(json.dumps({'reason': 'build-finished', 'success': True}))\n",
                encoding="utf-8",
            )
            cargo.chmod(cargo.stat().st_mode | stat.S_IXUSR)
            readobj = work / "readobj"
            readobj.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "payload = pathlib.Path(sys.argv[-1]).read_bytes()\n"
                f"result = {original!r} if payload == {original_payload!r} else {replacement!r}\n"
                "print(json.dumps(result))\n",
                encoding="utf-8",
            )
            readobj.chmod(readobj.stat().st_mode | stat.S_IXUSR)
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(CHECK),
                    "--readobj",
                    str(readobj),
                    "--allowlist",
                    str(ALLOWLIST),
                    "--",
                    str(cargo),
                    "rustc",
                    "--bin",
                    "absd-kernel",
                    "--",
                ],
                capture_output=True,
                text=True,
                env={**os.environ, "CARGO_TARGET_DIR": str(work / "target")},
            )
            self.assert_fail(
                result,
                "absd_kernel::planted: 24576 bytes exceeds 4096 bytes",
            )
            diagnostic = work / "target" / "stack-frames" / "debug" / "absd-kernel"
            self.assertEqual(diagnostic.read_bytes(), original_payload)

    def test_make_check_all_reaches_the_gate(self):
        makefile = (Path(__file__).resolve().parents[1] / "Makefile").read_text(encoding="utf-8")
        self.assertIn("check-all: check\n", makefile)
        check = makefile.split("\ncheck:\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn("$(MAKE) check-kernel-stack-frames", check)


if __name__ == "__main__":
    unittest.main()
