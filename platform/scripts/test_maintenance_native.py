#!/usr/bin/env python3
"""Host tests of scripts/maintenance-native.py: its words, QEMU shapes and judging."""
from functools import partial
import importlib.util
import os
from pathlib import Path
import socket
import threading
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("maintenance_native", Path(__file__).with_name("maintenance-native.py"))
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)
slot = 12
address = f"00:{slot:02x}.0"
judge = partial(native.judge, slot=slot)
ordered = [m.replace("{controller}", address) for m in native.CASE_A_ORDERED]


def chunk(offset, text):
    return f"EXTERNAL OUTPUT CHUNK offset={offset:016x} data={text.encode().hex()}"


# The boot phase in the producers' order (ordered), then the login
# prompt, the session's own echo of the report (not kernel evidence), and the end.
REPORT_LINES = ["ABSD_MAINTENANCE_REPORT v1", "guard dirty",
                "file path=/home/operator/sentinel.txt size=45 sha256=ab",
                "target_writes=0 target_flushes=0", "ABSD_MAINTENANCE_REPORT_END"]
CASE_A_BOOT = [
    "ABSD KERNEL BOOT",
    "AMDVI OPERATOR unit=enabled env=hypervisor",
    "BLOCK BACKEND ram access=read-write",
    f"DMA CONTAIN TAKEN pci={address} driver=ahci inherited=0",
    f"AHCI CONTROLLER pci={address} bus mastering found on: turned off at takeover",
    f"AHCI CONTROLLER pci={address} vendor=8086 device=2922 serial=target1",
    "BLOCK PARTITION guid=5a8b3c2d-1e4f-4a6b-8c9d-0e1f2a3b4c5d disk_guid=x first_lba=2048 sectors=262144 (of device_sectors=266240)",
    "MAINTENANCE TARGET published access=read-only",
    "MAINTENANCE TARGET OK sectors=262144 access=read-only",
    "MAINTENANCE TARGET HELD stage=self-tests",
    "PROCESS RECORDS READY",
    "USER INIT STARTED",
    "FILE SERVER START pid=2 channels=21",
    *REPORT_LINES,
    "ABSD_MAINTENANCE_EXPORTED path=/var/maintenance/report.txt bytes=400",
    "MAINTENANCE INSPECTOR outcome=Exited(0)",
    chunk(0, "LOCAL READY boot=1 enrolled=1\n"),
    "Console 1. Press Ctrl-] then ? for console options.",
]
CASE_A_SESSION = [
    "operator token: ",
    "Signed in.",
    "absd$ cat /var/maintenance/report.txt",
    *REPORT_LINES,
    "absd$ shutdown",
    "SERVED SHUTDOWN action=halt worker_status=0 file_server_status=0 orphans_reaped=0 drained=true",
]
CASE_A_CONSOLE = "\n".join([*CASE_A_BOOT, *CASE_A_SESSION])

# The kernel log ring as `dmesg` prints it in the session: kernel lines after
# init claimed the display, with the retirement in the producers' order.
def record(seq, text, ticks=100):
    # As dmesg renders a kernel serial line: the first token as source, flagged inferred.
    return f"{seq} ticks={ticks} info {text.split()[0]} inferred: {text}"


def service(seq, text, pid=4, ticks=100):
    return f"{seq} ticks={ticks} info service.sshd: pid={pid} stream=stdout {text}"


CASE_A_DMESG = "\n".join([
    "# kernel log boot=d5b50ea7 (sequences and ticks scoped to this boot)",
    "# retained history begins at sequence 80; earlier records overwritten",
    record(90, "KLOG userspace handoff retained early message"),
    record(210, "SPAWN OK pid=2 parent=1 program=file-server"),
    record(211, "SPAWN OK pid=3 parent=1 program=maintenance-inspector"),
    record(212, "USER EXIT pid=3 status=0"),
    record(213, "AHCI PORT WITHDRAWN reason=retired stop=confirmed dma=off"),
    record(214, "MAINTENANCE TARGET retired target_generation=1"),
    record(215, "SPAWN OK pid=4 parent=1 program=external-workload"),
    record(216, "SPAWN OK pid=5 parent=4 program=logd"),
    service(217, "sshd: network 10.0.2.15/24 gateway 10.0.2.2 (/etc/network.conf)"),
])
CASE_B_DMESG = "\n".join([record(90, "KLOG userspace handoff retained early message"),
                           record(210, "SPAWN OK pid=2 parent=1 program=file-server"),
                           record(211, "SPAWN OK pid=4 parent=1 program=external-workload")])


def without(lines, marker):
    return [l for l in lines if marker not in l]


CASE_B_CONSOLE = "\n".join([
    "ABSD KERNEL BOOT", "AMDVI OPERATOR unit=enabled", "BLOCK BACKEND ram access=read-write",
    "AHCI UNAVAILABLE Absent", "maintenance target: none", "FILE SERVER START pid=2 channels=21",
    "Console 1. Press Ctrl-] then ? for console options.",
    "SERVED SHUTDOWN action=halt worker_status=0",
])


class Words(unittest.TestCase):
    def test_process_monitor_uses_current_console_text(self):
        source = (Path(__file__).with_name("native-process-monitor") / "native-monitor.py").read_text()
        self.assertIn('console.expect(b"Signed in.")', source)
        self.assertNotIn("Authenticated operator.", source)

    def test_moved_controller_matches_the_word_and_the_evidence(self):
        for moved in (5, 19):
            at = f"00:{moved:02x}.0"
            self.assertIn(f"ahci@{at}", native.menu_word(native.PARTITION_GUID, moved))
            self.assertIn(f"ich9-ahci,id=a7,addr={moved:#x}", native.drives("A", "/t.img", moved))
            self.assertFalse(native.judge("A", CASE_A_CONSOLE, slot=moved)[0])
            self.assertTrue(native.judge("A", CASE_A_CONSOLE.replace(address, at), slot=moved)[0])

    def test_menu_word_names_the_target_and_nothing_debug(self):
        word = native.menu_word(native.PARTITION_GUID, slot)
        for needed in ("net", "fsd", "served", "block-module", f"dma-contain=ahci@{address}",
                       "maintenance-target=target1", f"maintenance-partition={native.PARTITION_GUID}"):
            self.assertIn(needed, word.split())
        self.assertNotIn("halt-on-exit", word)
        self.assertNotIn("ahci-disk=", word)
        self.assertNotIn("ahci-write=", word)

    def test_layout_of_the_default_image(self):
        geometry = native.layout(262144)
        self.assertEqual(geometry, {"first_lba": 2048, "sectors": 262144, "last_lba": 264191, "disk_sectors": 266240})

    def test_guid_raw_hex_is_the_on_disk_order(self):
        self.assertEqual(native.guid_raw_hex("5a8b3c2d-1e4f-4a6b-8c9d-0e1f2a3b4c5d"), "2d3c8b5a4f1e6b4a8c9d0e1f2a3b4c5d")
        self.assertEqual(native.guid_raw_hex(native.ABSD_TYPE), "a714f67a5b2cba4eb8f6217aec90357a")


class BuiltIso(unittest.TestCase):
    """cmd_iso checks the ISO make wrote: step 0, the menu word, no disk
    selection, the RAM operator module, nothing else."""

    def iso(self, grub):
        from test_p2_boot_binding import iso
        return iso(b"\x7fELF maintenance fixture kernel", grub)

    def test_the_recipe_output_is_accepted_and_near_misses_refused(self):
        import tempfile
        ob = native.ob
        word = native.menu_word(native.PARTITION_GUID, slot)
        good = ob.durable_grub(ob.durable_boot_line(0, word, "")).replace(
            b"  boot\n", b"  module2 /boot/absd-operator.img absd-block\n  boot\n")
        bad = {
            "recipe block selection": good.replace(b"  dev-vm", b" nvme-write=absd dev-vm"),
            "no RAM module": ob.durable_grub(ob.durable_boot_line(0, word, "")),
            "extra word": good.replace(b" dev-vm\n", b" dev-vm debug\n"),
        }
        with tempfile.TemporaryDirectory() as directory:
            built = Path(directory) / "absd-durable-0.iso"
            built.write_bytes(self.iso(good))
            native.check_built_iso(built, word)
            for label, grub in bad.items():
                with self.subTest(label):
                    built.write_bytes(self.iso(grub))
                    with self.assertRaisesRegex(ob.BindingError, "durable ISO GRUB config differs"):
                        native.check_built_iso(built, word)

    def test_the_ram_member_must_be_the_selected_source(self):
        # R6: the module2 directive alone did not establish the RAM member.
        import hashlib
        import os
        import tempfile
        from test_native_installer import fixture_iso
        word = native.menu_word(native.PARTITION_GUID, slot)
        grub = native.ob.durable_grub(native.ob.durable_boot_line(0, word, "")).replace(
            b"  boot\n", b"  module2 /boot/absd-operator.img absd-block\n  boot\n")
        def built(member):
            files = {"boot/grub/grub.cfg": grub, "boot/absd-kernel": b"\x7fELF fixture"}
            if member is not None:
                files["boot/absd-operator.img"] = member
            return bytes(fixture_iso(files))
        source = b"legacy unmarked RAM source"
        want = hashlib.sha256(source).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            native.check_ram_member(work, built(source), want, work)
            for label, member in (("missing", None), ("other bytes", b"substituted RAM module")):
                with self.subTest(label), self.assertRaises(SystemExit):
                    native.check_ram_member(work, built(member), want, work)
            kernel = os.environ.get("ABSD_TEST_KERNEL")
            if kernel is None:
                return
            kernel = Path(kernel)
            # A marked layout, staged by the kernel's own ram_module.py.
            spec = __import__("importlib.util").util.spec_from_file_location("rm", kernel / "scripts/ram_module.py")
            rm = __import__("importlib.util").util.module_from_spec(spec)
            spec.loader.exec_module(rm)
            sectors = 8
            header = bytearray(512)
            header[:8] = b"ABSDLAY1"
            __import__("struct").pack_into("<II", header, 8, 3, 9)
            __import__("struct").pack_into("<Q", header, 16, sectors)
            __import__("struct").pack_into("<Q", header, 504, rm.checksum(header[:504]))
            marked = bytes(header) + bytes(range(256)) * 2 * (sectors - 1)
            (work / "src.img").write_bytes(marked)
            rm.build(work / "src.img", work / "staged.img")
            member = (work / "staged.img").read_bytes()
            native.check_ram_member(kernel, built(member), hashlib.sha256(marked).hexdigest(), work)
            with self.assertRaises(SystemExit):
                native.check_ram_member(kernel, built(member), hashlib.sha256(marked + b"x").hexdigest(), work)


class Shapes(unittest.TestCase):
    def test_case_b_has_no_controller(self):
        self.assertEqual(native.drives("B", "/t.img", slot), [])

    def test_case_a_has_one_disk_on_the_contained_controller(self):
        argv = native.drives("A", "/t.img", slot)
        self.assertEqual(argv.count("ide-hd,bus=a7.0,drive=s0,serial=target1"), 1)
        self.assertEqual(sum("ide-hd" in word for word in argv), 1)
        self.assertIn(f"ich9-ahci,id=a7,addr={slot:#x}", argv)
        self.assertTrue(all("snapshot=on" in word for word in argv if word.startswith("if=none")))

    def test_case_c_has_two_ports_with_the_same_serial_and_image(self):
        argv = native.drives("C", "/t.img", slot)
        self.assertEqual([word for word in argv if word.startswith("ide-hd")],
                         ["ide-hd,bus=a7.0,drive=s0,serial=target1", "ide-hd,bus=a7.1,drive=s1,serial=target1"])
        self.assertEqual(sum("file=/t.img" in word for word in argv), 2)

    def test_qemu_ram_policy_preserves_fixture_and_larger_requests(self):
        for requested, expected in [('256M', '1024M'), ('2G', '2G')]:
            with self.subTest(ram=requested), patch.dict(os.environ, ABSD_GUEST_RAM=requested):
                argv = native.qemu_argv('qemu-system-x86_64', 'A', '/a.iso', '/t.img', '/run', slot)
                self.assertEqual(argv.count('-m'), 1)
                self.assertEqual(argv[argv.index('-m') + 1], expected)
        with patch.dict(os.environ, ABSD_GUEST_RAM='128M'), self.assertRaises(ValueError):
            native.qemu_argv('qemu-system-x86_64', 'A', '/a.iso', '/t.img', '/run', slot)

    def test_qemu_argv_is_the_q10_shape(self):
        argv = native.qemu_argv("qemu-system-x86_64", "A", "/a.iso", "/t.img", "/run", slot)
        self.assertIn("amd-iommu,dma-remap=on", argv)
        self.assertEqual(argv[argv.index("-boot") + 1], "order=d")
        self.assertEqual(argv[argv.index("-nic") + 1], "none")
        self.assertNotIn("-no-shutdown", argv)
        chardev = argv[argv.index("-chardev") + 1]
        self.assertIn("server=on,wait=on", chardev)
        self.assertIn("logfile=/run/console.log", chardev)
        self.assertIn("isa-debug-exit,iobase=0xf4,iosize=0x04", argv)
        self.assertNotIn("e1000", " ".join(argv))


class Judging(unittest.TestCase):
    def test_external_chunks_decode_in_offset_order(self):
        text = "\n".join([chunk(6, "world\n"), chunk(0, "hello "), "noise"])
        self.assertEqual(native.external_text(text), "hello world\n")

    def test_case_a_passes_on_its_markers(self):
        ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=CASE_A_DMESG)
        self.assertTrue(ok, "\n".join(lines))

    def test_case_a_needs_the_kernel_ring_for_the_retirement(self):
        # bob round 14: the UART carries no kernel line after init's claim, so the
        # retirement is judged from dmesg, each record once and in sequence order.
        ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg="")
        self.assertFalse(ok)
        self.assertTrue(any(l.startswith("MISSING dmesg records parsed: 0") for l in lines), lines)
        for drop in ("MAINTENANCE TARGET retired", "AHCI PORT WITHDRAWN", "USER EXIT pid=3", "program=maintenance-inspector"):
            ring = "\n".join(l for l in CASE_A_DMESG.split("\n") if drop not in l)
            self.assertFalse(judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=ring)[0], drop)
        # Out of sequence: the retirement recorded before the inspector's exit.
        swapped = CASE_A_DMESG.replace("212 ticks", "999 ticks")
        ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=swapped)
        self.assertFalse(ok)
        self.assertTrue(any(l.startswith("ORDER   ring:") for l in lines), lines)
        # Record order on the page does not matter, sequence does.
        shuffled = "\n".join(reversed(CASE_A_DMESG.split("\n")))
        self.assertTrue(judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=shuffled)[0])
        # Twice, or an unsafe withdrawal, or the probe-failure reason: refused.
        self.assertFalse(judge("A", CASE_A_CONSOLE, after_prompt=True,
                                      dmesg=CASE_A_DMESG + "\n" + record(220, "MAINTENANCE TARGET retired target_generation=1"))[0])
        self.assertFalse(judge("A", CASE_A_CONSOLE, after_prompt=True,
                                      dmesg=CASE_A_DMESG.replace("stop=confirmed dma=off", "stop=failed dma=on"))[0])
        self.assertFalse(judge("A", CASE_A_CONSOLE, after_prompt=True,
                                      dmesg=CASE_A_DMESG + "\n" + record(220, "AHCI PORT WITHDRAWN reason=first-read stop=confirmed dma=off"))[0])

    def test_service_output_is_not_kernel_evidence(self):
        # Codex review-14: the four required records as a service's captured stdout.
        kernel_only = "\n".join(l for l in CASE_A_DMESG.split("\n")
                                 if not any(m in l for m in ("program=maintenance-inspector", "USER EXIT pid=3",
                                                             "AHCI PORT WITHDRAWN", "MAINTENANCE TARGET retired")))
        substituted = "\n".join([kernel_only,
                                  service(211, "SPAWN OK pid=3 parent=1 program=maintenance-inspector"),
                                  service(212, "USER EXIT pid=3 status=0"),
                                  service(213, "AHCI PORT WITHDRAWN reason=retired stop=confirmed dma=off"),
                                  service(214, "MAINTENANCE TARGET retired target_generation=1")])
        ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=substituted)
        self.assertFalse(ok)
        self.assertTrue(any(l.startswith("COUNT   ring: inspector spawned") for l in lines), lines)
        # A service record carrying a forbidden phrase is not a kernel refusal either.
        with_noise = CASE_A_DMESG + "\n" + service(218, "AHCI PORT WITHDRAWN reason=first-read echoed by a shell")
        self.assertTrue(judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=with_noise)[0])

    def test_ring_records_must_be_complete_messages(self):
        for damaged in (CASE_A_DMESG.replace("214 ticks=100 info MAINTENANCE inferred: MAINTENANCE TARGET retired target_generation=1",
                                             "214 ticks=100 info MAINTENANCE inferred truncated: MAINTENANCE TARGET retired target_generation=1"),
                        CASE_A_DMESG.replace("MAINTENANCE TARGET retired target_generation=1",
                                             "MAINTENANCE TARGET retired target_generation=1 and more"),
                        CASE_A_DMESG.replace("USER EXIT pid=3 status=0", "USER EXIT pid=3 status=0 extra")):
            self.assertFalse(judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=damaged)[0])
        parsed = native.ring_records(CASE_A_DMESG)
        self.assertEqual(parsed[0], (90, "KLOG", ["inferred"], "KLOG userspace handoff retained early message"))
        self.assertEqual(parsed[-1][1], "service.sshd")
        # A record without the inferred flag and a service record are not kernel evidence,
        # even with a kernel-looking source; a tokenless kernel line renders as `kernel inferred`.
        self.assertEqual(native.kernel_records([(1, "MAINTENANCE", [], "MAINTENANCE TARGET retired target_generation=1"),
                                                (2, "service.sshd", ["inferred"], "x"),
                                                (3, "kernel", ["inferred"], "  odd line")]), [(3, "  odd line")])

    def test_ring_coverage_needs_the_pre_claim_anchor(self):
        # Codex review-14: an evicted window could hide a forbidden withdrawal.
        unanchored = "\n".join(l for l in CASE_A_DMESG.split("\n") if "KLOG userspace handoff" not in l)
        ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=unanchored)
        self.assertFalse(ok)
        self.assertTrue(any(l.startswith("MISSING ring: coverage anchor") for l in lines), lines)
        anchored_by_service = unanchored + "\n" + service(91, "KLOG userspace handoff retained early message")
        self.assertFalse(judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=anchored_by_service)[0])

    def test_the_session_echo_of_dmesg_is_not_a_uart_retirement(self):
        # bob round 15: the session's `dmesg` echoed the retirement after the prompt.
        echoed = "\n".join([*CASE_A_BOOT, *CASE_A_SESSION[:-2], "absd$ dmesg", *CASE_A_DMESG.split("\n"), *CASE_A_SESSION[-2:]])
        ok, lines = judge("A", echoed, after_prompt=True, dmesg=CASE_A_DMESG)
        self.assertTrue(ok, "\n".join(l for l in lines if not l.startswith(("ok", "once", "absent"))))

    def test_codex_absence_counterexamples_fail(self):
        # Codex review-16: a real forbidden kernel event after the prompt, in the ring
        # or in the UART shutdown drain; damaged forbidden evidence; reported loss.
        terminal = "DMA CONTAIN TERMINAL reason=test other-events=0 record=incomplete qualification=none"
        ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=CASE_A_DMESG + "\n" + record(158, terminal))
        self.assertFalse(ok)
        self.assertIn("FOUND   ring: DMA CONTAIN TERMINAL", lines)
        drained = CASE_A_CONSOLE + "\n" + terminal
        ok, lines = judge("A", drained, after_prompt=True, dmesg=CASE_A_DMESG)
        self.assertFalse(ok)
        self.assertIn("FOUND   drain: DMA CONTAIN TERMINAL", lines)
        damaged = CASE_A_DMESG + "\n999 ticks=100 info unknown inferred damaged: AHCI PORT WITHDRAWN reason=first-read stop=confirmed dma=off"
        ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=damaged)
        self.assertFalse(ok)
        self.assertIn("FOUND   ring: AHCI PORT WITHDRAWN reason=first-read", lines)
        for notice in ("# lost 3 overwritten records; retained oldest=220",
                       "# producer contention drops=1 (bytes or complete emit attempts)"):
            ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=CASE_A_DMESG + "\n" + notice)
            self.assertFalse(ok, notice)
            self.assertTrue(any(l.startswith("FOUND   ring: loss notice") for l in lines), lines)
        # The retained-history notice is not a loss; the claim line is always stated.
        ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=CASE_A_DMESG)
        self.assertTrue(ok)

    def test_kernel_distress_fails_even_with_an_orderly_halt(self):
        # LANE-COMMON-RULES 2026-11-09: a printed panic or fault is FAIL wherever the
        # judge reads, even when the boot keeps its order and halts cleanly (status 3).
        for distress in ("ABSD PANIC: x", "KERNEL FAULT vector=14 error=2 rip=0x1"):
            marker = distress.split(":")[0] if distress.startswith("ABSD") else "KERNEL FAULT vector="
            boot = "\n".join([*CASE_A_BOOT[:11], distress, *CASE_A_BOOT[11:], *CASE_A_SESSION])
            ok, lines = judge("A", boot, after_prompt=True, dmesg=CASE_A_DMESG)
            self.assertFalse(ok, distress)
            self.assertIn(f"FOUND   {marker}", lines)
            ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=CASE_A_DMESG + "\n" + record(218, distress))
            self.assertFalse(ok, distress)
            self.assertIn(f"FOUND   ring: {marker}", lines)
            ok, lines = judge("A", CASE_A_CONSOLE + "\n" + distress, after_prompt=True, dmesg=CASE_A_DMESG)
            self.assertFalse(ok, distress)
            self.assertIn(f"FOUND   drain: {marker}", lines)
            b = CASE_B_CONSOLE.replace("maintenance target: none", "maintenance target: none\n" + distress)
            self.assertFalse(judge("B", b, dmesg=CASE_B_DMESG)[0], distress)
        self.assertTrue(judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=CASE_A_DMESG)[0])
        self.assertTrue(any(l.startswith("claim   forbidden kernel events absent") for l in lines))
        # A damaged forbidden record fails case B's ring as well.
        self.assertFalse(judge("B", CASE_B_CONSOLE, ["SERVED SHUTDOWN action=halt"],
                                      dmesg=CASE_B_DMESG + "\n999 ticks=100 info unknown inferred damaged: MAINTENANCE TARGET published access=read-only")[0])

    def test_a_retirement_on_the_uart_is_premature(self):
        # bob round 8: a retirement before init's claim of the display shows on the UART.
        at = next(i for i, l in enumerate(CASE_A_BOOT) if l == "USER INIT STARTED")
        early = CASE_A_BOOT[:at] + ["AHCI PORT WITHDRAWN reason=retired stop=confirmed dma=off",
                                    "MAINTENANCE TARGET retired target_generation=1"] + CASE_A_BOOT[at:]
        ok, lines = judge("A", "\n".join([*early, *CASE_A_SESSION]), after_prompt=True, dmesg=CASE_A_DMESG)
        self.assertFalse(ok)
        self.assertIn("FOUND   MAINTENANCE TARGET retired", lines)

    def test_every_case_needs_the_coverage_anchor(self):
        # Codex review-17: a forbidden record evicted by 128 later ones before the snapshot
        # reads as zero loss to a fresh cursor; without the anchor B's absence is unestablished.
        evicted = "\n".join(["# kernel log boot=x (sequences and ticks scoped to this boot)",
                              "# retained history begins at sequence 300; earlier records overwritten",
                              *(record(300 + i, f"SPAWN OK pid={i} parent=1 program=file-server") for i in range(128))])
        ok, lines = judge("B", CASE_B_CONSOLE, ["SERVED SHUTDOWN action=halt"], dmesg=evicted)
        self.assertFalse(ok)
        self.assertTrue(any(l.startswith("MISSING ring: coverage anchor") for l in lines), lines)
        for case in ("C", "D"):
            console = CASE_B_CONSOLE.replace("AHCI UNAVAILABLE Absent",
                                             "MAINTENANCE TARGET REFUSED ambiguous-ports present=2" if case == "C" else "BLOCK PARTITION REFUSED not-found")
            self.assertFalse(judge(case, console, ["SERVED SHUTDOWN action=halt"], dmesg=evicted)[0], case)
            self.assertTrue(judge(case, console, ["SERVED SHUTDOWN action=halt"], dmesg=CASE_B_DMESG)[0], case)

    def test_other_cases_rings_carry_no_publication(self):
        self.assertTrue(judge("B", CASE_B_CONSOLE, ["SERVED SHUTDOWN action=halt"], dmesg=CASE_B_DMESG)[0])
        for leak in ("MAINTENANCE TARGET published access=read-only", "SPAWN OK pid=3 parent=1 program=maintenance-inspector"):
            self.assertFalse(judge("B", CASE_B_CONSOLE, ["SERVED SHUTDOWN action=halt"],
                                          dmesg=CASE_B_DMESG + "\n" + record(220, leak))[0], leak)

    def test_the_fixture_carries_every_ordered_marker_once_in_order(self):
        boot = "\n".join(CASE_A_BOOT)
        positions = [boot.find(m) for m in ordered]
        self.assertTrue(all(p >= 0 for p in positions), positions)
        self.assertEqual(positions, sorted(positions))
        self.assertTrue(all(boot.count(m) == 1 for m in ordered))

    def test_every_adjacent_swap_in_the_order_fails(self):
        # The class, not an instance: swapping any two adjacent producer lines fails.
        boot = list(CASE_A_BOOT)
        index = {m: next(i for i, l in enumerate(boot) if m in l) for m in ordered}
        for first, then in zip(ordered, ordered[1:]):
            swapped = list(boot)
            i, j = index[first], index[then]
            swapped[i], swapped[j] = swapped[j], swapped[i]
            ok, lines = judge("A", "\n".join([*swapped, *CASE_A_SESSION]), after_prompt=True, dmesg=CASE_A_DMESG)
            self.assertFalse(ok, (first, then))
            self.assertTrue(any(l.startswith("ORDER  ") for l in lines), (first, then))

    def test_every_marker_moved_to_the_end_of_the_boot_fails(self):
        boot = list(CASE_A_BOOT)
        for marker in ordered[:-1]:
            line = next(l for l in boot if marker in l)
            moved = [*without(boot, marker), line]
            ok, lines = judge("A", "\n".join([*moved, *CASE_A_SESSION]), after_prompt=True, dmesg=CASE_A_DMESG)
            self.assertFalse(ok, marker)

    def test_codex_report_and_export_moved_below_retirement_fail(self):
        # Codex review-10: the whole report/export block, or only the export line, after retirement.
        block = [*REPORT_LINES, "ABSD_MAINTENANCE_EXPORTED path=/var/maintenance/report.txt bytes=400"]
        boot = [l for l in CASE_A_BOOT if l not in block]
        at = next(i for i, l in enumerate(boot) if l.startswith("MAINTENANCE INSPECTOR outcome"))
        moved = boot[:at + 1] + block + boot[at + 1:]
        self.assertFalse(judge("A", "\n".join([*moved, *CASE_A_SESSION]), after_prompt=True, dmesg=CASE_A_DMESG)[0])
        export = block[-1]
        boot = without(CASE_A_BOOT, "ABSD_MAINTENANCE_EXPORTED")
        at = next(i for i, l in enumerate(boot) if l.startswith("MAINTENANCE INSPECTOR outcome"))
        moved = boot[:at + 1] + [export] + boot[at + 1:]
        self.assertFalse(judge("A", "\n".join([*moved, *CASE_A_SESSION]), after_prompt=True, dmesg=CASE_A_DMESG)[0])

    def test_a_duplicated_or_missing_marker_fails(self):
        for marker in ("MAINTENANCE TARGET HELD stage=self-tests", "MAINTENANCE TARGET published access=read-only"):
            line = next(l for l in CASE_A_BOOT if marker in l)
            doubled = "\n".join([*CASE_A_BOOT, line, *CASE_A_SESSION])
            ok, lines = judge("A", doubled, after_prompt=True, dmesg=CASE_A_DMESG)
            self.assertFalse(ok, marker)
            self.assertTrue(any(l.startswith("COUNT  ") for l in lines), lines)
            self.assertFalse(judge("A", "\n".join([*without(CASE_A_BOOT, marker), *CASE_A_SESSION]), after_prompt=True, dmesg=CASE_A_DMESG)[0])

    def test_the_session_echo_of_the_report_is_not_kernel_evidence(self):
        # The report appears once in the boot phase and again when the session cats it.
        self.assertEqual(CASE_A_CONSOLE.count("ABSD_MAINTENANCE_REPORT v1"), 2)
        self.assertTrue(judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=CASE_A_DMESG)[0])
        # Without the boot-phase report, the session's copy does not stand in.
        boot = [l for l in CASE_A_BOOT if l not in REPORT_LINES]
        self.assertFalse(judge("A", "\n".join([*boot, *CASE_A_SESSION]), after_prompt=True, dmesg=CASE_A_DMESG)[0])

    def test_shutdown_is_required_once_after_the_prompt(self):
        no_shutdown = "\n".join([*CASE_A_BOOT, *without(CASE_A_SESSION, "SERVED SHUTDOWN")])
        self.assertFalse(judge("A", no_shutdown, after_prompt=True, dmesg=CASE_A_DMESG)[0])
        self.assertTrue(judge("A", no_shutdown, dmesg=CASE_A_DMESG)[0], "a run that did not reach shutdown is judged without it")
        early = "\n".join([*CASE_A_BOOT[:-1], "SERVED SHUTDOWN action=halt worker_status=0", CASE_A_BOOT[-1], *without(CASE_A_SESSION, "SERVED SHUTDOWN")])
        self.assertFalse(judge("A", early, after_prompt=True, dmesg=CASE_A_DMESG)[0])

    def test_kernel_markers_count_only_on_the_raw_console(self):
        # Codex review-07: a copy of a kernel line inside the worker's hex chunks is not evidence.
        for marker in ("MAINTENANCE TARGET HELD stage=self-tests", "MAINTENANCE TARGET OK sectors=262144 access=read-only"):
            smuggled = "\n".join([*without(CASE_A_BOOT, marker), chunk(99, marker + "\n"), *CASE_A_SESSION])
            ok, lines = judge("A", smuggled, after_prompt=True, dmesg=CASE_A_DMESG)
            self.assertFalse(ok, marker)

    def test_case_a_fails_on_a_refusal(self):
        # A refusal is a boot-phase line; one echoed after the prompt is the session's.
        refused = "\n".join([*CASE_A_BOOT, "ABSD_MAINTENANCE_REFUSED v1 reason=mount", *CASE_A_SESSION])
        ok, lines = judge("A", refused, after_prompt=True, dmesg=CASE_A_DMESG)
        self.assertFalse(ok)
        self.assertIn("FOUND   ABSD_MAINTENANCE_REFUSED", lines)
        # Echoed inside the session (before the last shell prompt): the session's, not judged.
        echoed = "\n".join([*CASE_A_BOOT, *CASE_A_SESSION[:-2], "absd$ cat note", "ABSD_MAINTENANCE_REFUSED v1 reason=mount", *CASE_A_SESSION[-2:]])
        self.assertTrue(judge("A", echoed, after_prompt=True, dmesg=CASE_A_DMESG)[0])
        # After the last shell prompt it is the shutdown drain, which is scanned.
        drained = "\n".join([*CASE_A_BOOT, *CASE_A_SESSION, "ABSD_MAINTENANCE_REFUSED v1 reason=mount"])
        ok, lines = judge("A", drained, after_prompt=True, dmesg=CASE_A_DMESG)
        self.assertFalse(ok)
        self.assertIn("FOUND   drain: ABSD_MAINTENANCE_REFUSED", lines)

    def test_case_a_requires_a_safe_withdrawal(self):
        safe = "AHCI PORT WITHDRAWN reason=retired stop=confirmed dma=off"
        for unsafe in ("AHCI PORT WITHDRAWN reason=retired stop=failed dma=on",
                       "AHCI PORT WITHDRAWN reason=retired stop=failed dma=off",
                       "AHCI PORT WITHDRAWN reason=retired stop=confirmed dma=on"):
            ok, lines = judge("A", CASE_A_CONSOLE, after_prompt=True, dmesg=CASE_A_DMESG.replace(safe, unsafe))
            self.assertFalse(ok, unsafe)

    def test_case_a_fails_when_the_target_retires_before_init(self):
        # bob round 8: retired during the boot self-tests, no inspector ever ran.
        boot = without(without(CASE_A_BOOT, "MAINTENANCE TARGET retired"), "AHCI PORT WITHDRAWN")
        at = next(i for i, l in enumerate(boot) if l == "USER INIT STARTED")
        early = boot[:at] + ["AHCI PORT WITHDRAWN reason=first-read stop=confirmed dma=off",
                             "MAINTENANCE TARGET retired target_generation=1"] + boot[at:]
        ok, lines = judge("A", "\n".join([*early, *CASE_A_SESSION]), after_prompt=True, dmesg=CASE_A_DMESG)
        self.assertFalse(ok)
        self.assertIn("FOUND   AHCI PORT WITHDRAWN reason=first-read", lines)

    def test_case_b_passes_without_a_target_and_fails_with_one(self):
        ok, lines = judge("B", CASE_B_CONSOLE)
        self.assertTrue(ok, "\n".join(lines))
        ok, lines = judge("B", CASE_B_CONSOLE + "\nMAINTENANCE TARGET published access=read-only")
        self.assertFalse(ok)
        ok, lines = judge("B", CASE_B_CONSOLE + "\nFSD MAINTENANCE prepared /var/maintenance")
        self.assertFalse(ok)
        self.assertIn("FOUND   /^FSD .*maintenance/", lines)

    def test_case_c_and_d_need_their_refusals(self):
        c = CASE_B_CONSOLE.replace("AHCI UNAVAILABLE Absent", "MAINTENANCE TARGET REFUSED ambiguous-ports present=2")
        self.assertTrue(judge("C", c)[0])
        self.assertFalse(judge("C", CASE_B_CONSOLE)[0])
        d = CASE_B_CONSOLE.replace("AHCI UNAVAILABLE Absent", "BLOCK PARTITION REFUSED not-found")
        self.assertTrue(judge("D", d)[0])
        self.assertFalse(judge("D", CASE_B_CONSOLE)[0])

    def test_the_merge22_refusals_fail_every_case(self):
        for refusal in ("BOOT INFO REFUSED reason=malformed-boot-info", "BLOCK MODULE REFUSED reason=x",
                        "AMDVI ENFORCE REFUSED stage=admit-table reason=EfrSupMismatch"):
            # Boot-phase lines: before the login prompt in A, anywhere in B's console.
            self.assertFalse(judge("A", "\n".join([refusal, *CASE_A_BOOT, *CASE_A_SESSION]), dmesg=CASE_A_DMESG)[0], refusal)
            self.assertFalse(judge("B", CASE_B_CONSOLE + "\n" + refusal)[0], refusal)


class FakeConsole(threading.Thread):
    """The guest side of a serial socket: a login prompt, then echoing commands."""

    def __init__(self, stream, token):
        super().__init__(daemon=True)
        self.stream, self.token, self.received = stream, token, []

    def run(self):
        self.stream.sendall(b"ABSD KERNEL BOOT\r\nConsole 1. Press Ctrl-] then ? for console options.\r\noperator token: ")
        line = self.readline()
        if line != self.token:
            self.stream.sendall(b"Authentication failed; retry in 2s.\r\n")
            return
        self.stream.sendall(b"Signed in.\r\nabsd$ ")
        while True:
            line = self.readline()
            if line is None:
                return
            self.received.append(line)
            self.stream.sendall(line + b"\r\n")  # the line discipline echoes the command
            if line.startswith(b"cat "):
                self.stream.sendall(b"ABSD_MAINTENANCE_REPORT v1\r\nguard dirty\r\nABSD_MAINTENANCE_REPORT_END\r\n")
            elif line.startswith(b"echo forged"):
                self.stream.sendall(b"sh: /var/maintenance/report.txt: read-only\r\nrc=1\r\n")
            self.stream.sendall(b"absd$ ")

    def readline(self):
        line = b""
        while not line.endswith(b"\r"):
            data = self.stream.recv(1)
            if not data:
                return None
            line += data
        return line[:-1]


class Gates(unittest.TestCase):
    def test_only_qemu_10_2_1_passes_the_version_gate(self):
        self.assertTrue(native.qemu_version_ok("QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1)"))
        for other in ("QEMU emulator version 10.2.0", "QEMU emulator version 10.20.0 (x)", "QEMU emulator version 10.2.2",
                      "QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.18)", "QEMU emulator version 10.2",
                      "qemu-system-x86_64: not found"):
            self.assertFalse(native.qemu_version_ok(other), other)

    def test_only_the_halt_status_is_an_orderly_end(self):
        self.assertTrue(native.halt_check(3)[0])
        for status in (0, 1, 2, 4, 5, 7, 137, -9, -11, -15, None):
            ok, line = native.halt_check(status)
            self.assertFalse(ok, status)
            self.assertTrue(line.startswith("FAILED"), line)
        self.assertIn("signal 9", native.halt_check(-9)[1])
        self.assertIn("still running", native.halt_check(None)[1])


class Session(unittest.TestCase):
    def test_console_logs_in_and_strips_the_echo(self):
        ours, theirs = socket.socketpair()
        with ours, theirs:
            guest = FakeConsole(theirs, b"ab" * 16)
            guest.start()
            console = native.Console(ours)
            console.login(b"ab" * 16, 5)
            shown = console.command("cat /var/maintenance/report.txt", 5)
            self.assertEqual(native.extract_report(shown),
                             "ABSD_MAINTENANCE_REPORT v1\nguard dirty\nABSD_MAINTENANCE_REPORT_END\n")
            self.assertEqual(native.parse_rc(console.command("echo forged > /var/maintenance/report.txt; echo rc=$?", 5)), 1)
            self.assertEqual(guest.received[0], b"cat /var/maintenance/report.txt")
            self.assertIn(b"operator token: ", console.transcript)
            self.assertNotIn(b"ab" * 16, console.transcript)  # the token is never echoed

    def test_console_times_out_without_a_prompt(self):
        ours, theirs = socket.socketpair()
        with ours, theirs:
            console = native.Console(ours)
            with self.assertRaises(TimeoutError):
                console.expect(b"operator token: ", 0.2)

    def test_report_block_is_cut_from_a_cat(self):
        shown = "ABSD_MAINTENANCE_REPORT v1\r\nguard dirty\r\nABSD_MAINTENANCE_REPORT_END\r\n"
        self.assertEqual(native.extract_report(shown), "ABSD_MAINTENANCE_REPORT v1\nguard dirty\nABSD_MAINTENANCE_REPORT_END\n")
        self.assertIsNone(native.extract_report("cat: /var/maintenance/report.txt: not found\r\n"))

    def test_sha256sum_and_rc_parse(self):
        digest = "a" * 64
        self.assertEqual(native.parse_sha256sum(f"{digest}  /var/maintenance/report.txt\n"), digest)
        self.assertIsNone(native.parse_sha256sum("sha256sum: cannot open\n"))
        self.assertEqual(native.parse_rc("sh: cannot create /var/maintenance/report.txt\r\nrc=1\r\n"), 1)
        self.assertEqual(native.parse_rc("rc=0\n"), 0)
        self.assertIsNone(native.parse_rc("no status\n"))


if __name__ == "__main__":
    unittest.main()
