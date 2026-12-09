#!/usr/bin/env python3
"""Offline lifecycle verdict controls, no guest or network activity."""
import importlib.util
from pathlib import Path
import signal
import struct
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("matrix", Path(__file__).with_name("native-dhcp-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

ACTIVE = ("DHCP LIFECYCLE EMBEDDED v1\n"
          "DHCP LIFECYCLE ACTIVE address=192.0.2.100/24 router=192.0.2.1 resolver=192.0.2.1 "
          "xid=123 request_ms=1000 renew_ms=61000 rebind_ms=106000 expires_ms=121000\n")
RENEWED = ("DHCP LIFECYCLE RENEWED address=192.0.2.100/24 router=192.0.2.1 resolver=192.0.2.1 "
           "xid=456 request_ms=62000 renew_ms=122000 rebind_ms=167000 expires_ms=182000\n"
           "DHCP LIFECYCLE DONE outcome=renewed observed_ms=63000 retired=true config=refused grant=refused refused=0\n")
EXPIRED = ("DHCP LIFECYCLE DONE outcome=expired observed_ms=121000 retired=true config=refused grant=refused refused=0\n")
BROADCAST = bytes([255]) * 4
BROADCAST_MAC = bytes([255]) * 6
# Linux neighbor request reproduced from the tuple in NATIVE-DHCP-DIRECTED-ARP.md.
DIRECTED_ARP = bytes.fromhex(
    "525400123456 525500000301 0806 0001080006040001"
    " 525500000301 c0000201 000000000000 c0000264"
)


def captured(name):
    return bytes.fromhex((m.ROOT / "fixtures/native-dhcp" / f"captured-{name}.hex").read_text())


def dhcp_payload(name, xid, *, renewal=False, ack=False):
    base = captured(name)
    header = bytearray(base[:240])
    header[4:8] = xid.to_bytes(4, "big")
    options = m.options(base)
    if renewal:
        header[12:16] = m.GUEST
        if not ack:
            del options[50], options[54]
    if ack:
        options[53] = bytes([5])
    return bytes(header) + b"".join(bytes([key, len(value)]) + value for key, value in options.items()) + b"\xff"


def packet(payload, source, target, source_mac, destination_mac, outgoing, dns=False):
    client_port, server_port = (7204, 53) if dns else (68, 67)
    source_port, target_port = (client_port, server_port) if outgoing else (server_port, client_port)
    udp = bytearray(struct.pack("!HHHH", source_port, target_port, 8 + len(payload), 0) + payload)
    pseudo = source + target + struct.pack("!BBH", 0, 17, len(udp))
    udp[6:8] = (m.boot.checksum(pseudo + udp) or 65535).to_bytes(2, "big")
    ipv4 = bytearray(bytes.fromhex("450000000000000040110000") + source + target)
    ipv4[2:4] = (20 + len(udp)).to_bytes(2, "big")
    ipv4[10:12] = m.boot.checksum(ipv4).to_bytes(2, "big")
    return destination_mac + source_mac + b"\x08\0" + ipv4 + udp


def arp(sender, target, source_mac=m.GUEST_MAC, destination_mac=BROADCAST_MAC, operation=1):
    return (destination_mac + source_mac + b"\x08\x06" + bytes.fromhex("000108000604")
            + operation.to_bytes(2, "big") + source_mac + sender
            + (destination_mac if operation == 2 else bytes(6)) + target)


def initial_frames():
    frames = []
    for name, outgoing, ack in (("discover", True, False), ("offer", False, False),
                                ("request", True, False), ("offer", False, True)):
        source, source_mac = (bytes(4), m.GUEST_MAC) if outgoing else (m.HOST, m.HOST_MAC)
        frames.append(packet(dhcp_payload(name, 123, ack=ack), source, BROADCAST,
                             source_mac, BROADCAST_MAC, outgoing))
    frames.extend([arp(bytes(4), m.GUEST)] * 3 + [arp(m.GUEST, m.GUEST)] * 2)
    frames.extend([arp(m.GUEST, m.HOST), arp(m.HOST, m.GUEST, m.HOST_MAC, m.GUEST_MAC, 2)])
    return frames


def maintenance_frame(phase, xid=456):
    if phase == "ack":
        return packet(dhcp_payload("offer", xid, renewal=True, ack=True),
                      m.HOST, m.GUEST, m.HOST_MAC, m.GUEST_MAC, False)
    ip, mac = (m.HOST, m.HOST_MAC) if phase == "renew" else (BROADCAST, BROADCAST_MAC)
    return packet(dhcp_payload("request", xid, renewal=True), m.GUEST, ip, m.GUEST_MAC, mac, True)


def capture(path, frames):
    header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    rows = b"".join(struct.pack("<IIII", index, 0, len(frame), len(frame)) + frame
                    for index, frame in enumerate(frames))
    path.write_bytes(header + rows)


class TranscriptTests(unittest.TestCase):
    def test_renewed_and_expired_are_distinct(self):
        self.assertEqual(m.lifecycle_output(ACTIVE + RENEWED, "renew")["refreshed"]["xid"], 456)
        self.assertIsNone(m.lifecycle_output(ACTIVE + EXPIRED, "expire")["refreshed"])
        with self.assertRaises(AssertionError):
            m.lifecycle_output(ACTIVE + EXPIRED, "renew")

    def test_retirement_and_observed_deadline_required(self):
        for changed in (EXPIRED.replace("121000", "120999"), EXPIRED.replace("grant=refused", "grant=live")):
            with self.assertRaises(AssertionError):
                m.lifecycle_output(ACTIVE + changed, "expire")

    def test_kernel_worker_mode_is_bound_before_launch(self):
        legacy, lifecycle = b"\x7fELF legacy", b"\x7fELF " + m.LIFECYCLE_MARKER
        for payload, mode in ((legacy, "acquire"), (lifecycle, "renew"), (lifecycle, "expire")):
            kernel = b"\x7fELF kernel " + payload
            m.bind_worker(kernel, payload, mode)
            with self.assertRaises(AssertionError):
                m.bind_worker(kernel + payload, payload, mode)
            wrong_mode = "renew" if mode == "acquire" else "acquire"
            with self.assertRaises(AssertionError):
                m.bind_worker(kernel, payload, wrong_mode)

    def test_linux_owned_peer_stop_is_confirmed_without_network(self):
        proc = subprocess.Popen(["/bin/sleep", "30"])
        try:
            receipt = m.pause_peer(proc)
            self.assertEqual(receipt["pid"], proc.pid)
            self.assertEqual(receipt["state"], "stopped")
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.send_signal(signal.SIGCONT)
            proc.wait(timeout=3)


class CaptureTests(unittest.TestCase):
    def inspect(self, frames, mode):
        report = m.lifecycle_output(ACTIVE + (RENEWED if mode == "renew" else EXPIRED), mode)
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "capture.pcap"
            capture(path, initial_frames() + frames)
            return m.inspect(path, report["active"], mode, report)

    def test_unicast_request_and_same_binding_ack_are_correlated(self):
        request, ack = maintenance_frame("renew"), maintenance_frame("ack")
        result = self.inspect([request, ack], "renew")
        self.assertEqual([r["phase"] for r in result["maintenance"]], ["renew", "ack"])
        for frames in ([request], [request, maintenance_frame("ack", xid=457)],
                       [maintenance_frame("renew", xid=123), ack], [ack, request]):
            with self.assertRaises(AssertionError):
                self.inspect(frames, "renew")

    def test_expiry_requires_renew_and_rebind_without_maintenance_ack(self):
        request, rebind = maintenance_frame("renew"), maintenance_frame("rebind", xid=457)
        result = self.inspect([request, rebind], "expire")
        self.assertEqual([r["phase"] for r in result["maintenance"]], ["renew", "rebind"])
        for frames in ([request], [rebind], [request, rebind, maintenance_frame("ack")]):
            with self.assertRaises(AssertionError):
                self.inspect(frames, "expire")

    def test_both_lifecycle_modes_admit_exact_directed_and_broadcast_linux_arp(self):
        for mode, terminal in (("renew", "ack"), ("expire", "rebind")):
            for destination in (m.GUEST_MAC, BROADCAST_MAC):
                with self.subTest(mode=mode, destination=destination):
                    request = destination + DIRECTED_ARP[6:]
                    result = self.inspect(
                        [request, maintenance_frame("renew"), maintenance_frame(terminal)], mode
                    )
                    self.assertEqual(result["arp"][-1]["destination_mac"], destination.hex())
                    self.assertEqual(result["arp"][-1]["target_mac"], bytes(6).hex())

    def test_both_lifecycle_modes_refuse_malformed_directed_linux_arp(self):
        substitutions = (
            (0, m.HOST_MAC),
            (6, bytes.fromhex("525500000399")),
            (14, b"\0\x02"),
            (20, b"\0\x02"),
            (22, m.GUEST_MAC),
            (28, bytes([192, 0, 2, 2])),
            (32, m.GUEST_MAC),
            (38, m.HOST),
        )
        malformed = [DIRECTED_ARP[:offset] + value + DIRECTED_ARP[offset + len(value):]
                     for offset, value in substitutions] + [DIRECTED_ARP[:-1]]
        malformed.append(BROADCAST_MAC + DIRECTED_ARP[6:32] + m.GUEST_MAC + DIRECTED_ARP[38:])
        for mode, terminal in (("renew", "ack"), ("expire", "rebind")):
            for request in malformed:
                with self.subTest(mode=mode, packet=request.hex()), self.assertRaises(AssertionError):
                    self.inspect([request, maintenance_frame("renew"), maintenance_frame(terminal)], mode)

    def test_existing_acquisition_keeps_delegated_dns_oracle(self):
        question = b"\x01a\x07example\0\0\x01\0\x01"
        query = bytes.fromhex("123401000001000000000000") + question
        answer = (bytes.fromhex("123481800001000100000000") + question
                  + bytes.fromhex("c00c000100010000000a0004c6336409"))
        dns = [packet(query, m.GUEST, m.HOST, m.GUEST_MAC, m.HOST_MAC, True, dns=True),
               packet(answer, m.HOST, m.GUEST, m.HOST_MAC, m.GUEST_MAC, False, dns=True)]
        active = {**m.lifecycle_output(ACTIVE + EXPIRED, "expire")["active"], "stop_ms": 5000}
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "capture.pcap"
            capture(path, initial_frames() + dns)
            result = m.inspect(path, active)
            self.assertEqual(result["answers"][0]["id"], "1234")
            capture(path, initial_frames() + [DIRECTED_ARP] + dns)
            with self.assertRaisesRegex(AssertionError, "unrelated Linux ARP request"):
                m.inspect(path, active)
            capture(path, initial_frames() + dns[:1])
            with self.assertRaises(AssertionError):
                m.inspect(path, active)


if __name__ == "__main__":
    unittest.main()
