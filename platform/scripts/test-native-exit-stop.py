#!/usr/bin/env python3
"""Negative controls for the kernel e1000 exit stop pair as the network
matrices accept it (kernel src/e1000.rs `shutdown`, kernel 4acc5d10).

Each matrix removes exactly one consecutive exit stop pair naming the boot's
one NIC CONTROLLER function, after the case outcome and followed by no case
output, before refusing NIC DISABLED; anything else must still fail."""
import importlib.util
import pathlib
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
STOP = (b"DMA STOP pci=00:03.0 path=e1000-exit outcome=stop-unconfirmed bme=clear "
        b"r4=attempted-unconfirmed step=device-stop\n")
EXIT = b"NIC DISABLED reason=exit latch=software-disabled rx-tx-stop=requested bme-readback=clear\n"
PAIR = STOP + EXIT
CONTROLLER = b"NIC CONTROLLER pci=00:03.0 vendor=8086 device=100e mac=52:54:00:12:34:56\n"
GOOD = CONTROLLER + b"NET WORKLOAD OK\nABSD BOOT OK\n" + PAIR
# Matrices that boot a supplied current kernel. native-ipv6-echo-matrix,
# native-ipv6-echo-boundary and native-tls-ipv6-matrix are proofs bound to
# pinned kernels that predate ab25778a: their serial has no exit pair, and
# they keep refusing any NIC DISABLED.
NATIVE = ("native-echo-matrix-arp",)


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def strippers():
    for name in NATIVE:
        yield name, load(name)._without_exit_stop, False
    yield "net-matrix", load("net-matrix").without_exit_stop, True


NEGATIVES = {
    "missing pair": CONTROLLER + b"ABSD BOOT OK\n",
    "missing stop": CONTROLLER + b"ABSD BOOT OK\n" + EXIT,
    "missing exit": CONTROLLER + b"ABSD BOOT OK\n" + STOP,
    "before boot ok": CONTROLLER + PAIR + b"ABSD BOOT OK\n",
    "reversed": CONTROLLER + b"ABSD BOOT OK\n" + EXIT + STOP,
    "separated": CONTROLLER + b"ABSD BOOT OK\n" + STOP + b"X\n" + EXIT,
    "repeated pair": GOOD + PAIR,
    "old outcome": GOOD.replace(b"stop-unconfirmed", b"blocked-unresolved"),
    "old exit": GOOD.replace(EXIT, b"NIC DISABLED reason=exit\n"),
    "unknown tx": GOOD.replace(EXIT, EXIT.rstrip() + b" tx=outcome-unknown\n"),
    "device reported": GOOD.replace(b"stop-unconfirmed", b"stopped-device-reported"),
    "confirmed outcome": GOOD.replace(b"stop-unconfirmed", b"stopped-settled"),
    "bme on": GOOD.replace(b"bme=clear", b"bme=on"),
    "other reason": GOOD.replace(b"reason=exit", b"reason=tx-timeout"),
    # Codex REJECT finding 5: another function, premature teardown.
    "other function": GOOD.replace(b"DMA STOP pci=00:03.0", b"DMA STOP pci=00:05.0"),
    "no controller line": GOOD.replace(CONTROLLER, b""),
    "second controller": CONTROLLER.replace(b"00:03.0", b"00:05.0") + GOOD,
    "nic stats after": GOOD + b"NIC STATS rx_frames=1 rx_refused=0 rx_missed=0 tx_frames=1 tx_refused=0 tx_errors=0 flags=1\n",
    "outcome after": CONTROLLER + b"DURABLE WORKLOAD OK\n" + PAIR + b"ABSD BOOT OK\n",
    "failed outcome after": CONTROLLER + PAIR + b"DURABLE WORKLOAD FAILED\n",
}


class DeadNIC(unittest.TestCase):
    def test_ring_fault_disable(self):
        net = load("net-matrix")
        stop = STOP.replace(b"e1000-exit", b"e1000-disable")
        disabled = EXIT.replace(b"reason=exit", b"reason=rx-head-outside-ring head=35")
        worker = (b"NETD DEAD NIC READY link=up disabled=no\n"
                  b"NETD DEAD NIC DONE passes=200 ms=2000 link_errors=200 last_error=-5 disabled=yes\n")
        serial = (CONTROLLER + b"NETWORK LINK OK rx_descriptors=32\nNIC RING FAULT INJECTED rdh=35\n"
                  + stop + disabled + b"EXTERNAL OUTPUT CHUNK offset=0000000000000000 data="
                  + worker.hex().encode() + b"\nNIC STATS rx_frames=0 flags=2\n"
                  b"DURABLE status=0 frames=0 processes=0 cells=0 pipes=0 block_reads=0\n"
                  b"DURABLE WORKLOAD OK\nABSD BOOT OK\n")
        child = mock.Mock()
        child.wait.return_value = child.poll.return_value = 3
        with (tempfile.TemporaryDirectory() as work,
              mock.patch.object(net, "build_iso", return_value=("unused", "unused")),
              mock.patch.object(net, "start_qemu", return_value=child)):
            log = pathlib.Path(work) / "deadnic.serial.log"
            log.write_bytes(serial)
            net.run_dead_nic(None, None, work)
            for bad in (serial.replace(disabled, disabled.split(b" latch")[0] + b"\n"),
                        serial.replace(b"head=35", b"head=34"),
                        serial.replace(b"software-disabled", b"enabled"),
                        serial.replace(b"stop=requested", b"stop=not-requested"),
                        serial.replace(b"readback=clear", b"readback=on"),
                        serial.replace(b"stop-unconfirmed", b"stopped-settled"),
                        serial.replace(stop, stop.replace(b"03.0", b"05.0")),
                        serial.replace(stop, b""), serial + disabled, serial + PAIR):
                with self.subTest(serial=bad), self.assertRaises(SystemExit):
                    log.write_bytes(bad)
                    net.run_dead_nic(None, None, work)


class ExitStop(unittest.TestCase):
    def test_pair_removed_and_other_disables_kept(self):
        for name, strip, _ in strippers():
            with self.subTest(name):
                self.assertNotIn(b"NIC DISABLED", strip(GOOD))
                kept = strip(b"NIC DISABLED reason=rx-head-outside-ring head=35\n" + GOOD)
                later = b"DMA STOP pci=00:05.0 path=virtio-blk-exit outcome=stopped-settled\n"
                self.assertTrue(strip(GOOD + later).endswith(later))
                self.assertIn(b"NIC DISABLED reason=rx-head", kept)

    def test_negatives_refused(self):
        for name, strip, _ in strippers():
            for label, raw in NEGATIVES.items():
                with self.subTest(name=name, case=label):
                    with self.assertRaises((AssertionError, SystemExit, ValueError)):
                        strip(raw)

    def test_failed_boot_without_boot_ok(self):
        # A failed boot also exits through exit_qemu: the native oracles take
        # its pair; net-matrix judges only completed boots and requires BOOT OK.
        for name, strip, requires_boot in strippers():
            with self.subTest(name):
                raw = CONTROLLER + b"DURABLE WORKLOAD FAILED\n" + PAIR
                if requires_boot:
                    with self.assertRaises((AssertionError, SystemExit, ValueError)):
                        strip(raw)
                else:
                    self.assertNotIn(b"NIC DISABLED", strip(raw))


if __name__ == "__main__":
    unittest.main()
