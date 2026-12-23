#!/usr/bin/env python3
"""The e1000 exit stop in a net boot's serial log.

A boot whose 82540 is still enabled at `exit_qemu` stops it through the one
stop authority (src/e1000.rs `shutdown`, src/stop_authority.rs; called from
src/main.rs `exit_qemu` after the boot's outcome is printed). With no
enforcement (dev-vm) the stop clears Bus Master Enable, but the 82540 has no
master-drain status. Engine readbacks leave the outcome
`stop-unconfirmed`. The boot then holds exactly these three lines, in this
order, for the function its one `NIC CONTROLLER pci=` line names:

    E1000 RX/TX disabled, bus mastering off, DMA drain unconfirmed
    DMA STOP pci=BB:DD.F path=e1000-exit outcome=stop-unconfirmed bme=clear r4=attempted-unconfirmed step=device-stop
    NIC DISABLED reason=exit latch=software-disabled rx-tx-stop=requested bme-readback=clear

The pair is teardown: it follows `ABSD BOOT OK`, and nothing after it is NIC,
network or workload output (a later device's own exit stop may follow).

Usage: check-nic-exit-stop.py LOG BODY

Fails unless that holds, and writes LOG without the pair to BODY. The
caller's forbidden-pattern check then runs on BODY, so every other
`NIC DISABLED` line still fails the boot. `--self-test` runs the judge
against a passing log and negative controls.
"""
import re
import sys

BDF = r"[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]"
STOP = re.compile(
    rf"DMA STOP pci=({BDF}) path=e1000-exit "
    r"outcome=stop-unconfirmed bme=clear r4=attempted-unconfirmed step=device-stop"
)
CONTROLLER = re.compile(rf"NIC CONTROLLER pci=({BDF}) .*")
EXIT_PREFIX = "NIC DISABLED reason=exit"
EXIT = EXIT_PREFIX + " latch=software-disabled rx-tx-stop=requested bme-readback=clear"
BOOT = "ABSD BOOT OK"
FENCE = "E1000 RX/TX disabled, bus mastering off, DMA drain unconfirmed"
# Output that belongs to the case, never to teardown.
CASE = re.compile(r"(NIC |NET |NETWORK |DURABLE |ABSD BOOT |init: |.*WORKLOAD )")


def body(text):
    lines = text.split("\n")
    stops = [i for i, line in enumerate(lines) if "path=e1000-exit" in line]
    exits = [i for i, line in enumerate(lines) if line.startswith(EXIT_PREFIX)]
    boots = [i for i, line in enumerate(lines) if line == BOOT]
    if len(stops) != 1 or len(exits) != 1 or len(boots) != 1:
        raise ValueError(
            f"expected one e1000 exit stop, one {EXIT!r} and one {BOOT!r}; "
            f"found {len(stops)}, {len(exits)}, {len(boots)}"
        )
    stop, end, boot = stops[0], exits[0], boots[0]
    found = STOP.fullmatch(lines[stop])
    if not found:
        raise ValueError(f"exit stop line differs: {lines[stop]!r}")
    if lines[end] != EXIT:
        raise ValueError(f"exit disable line differs: {lines[end]!r}")
    if end != stop + 1 or stop <= boot + 1 or lines[stop - 1] != FENCE or lines.count(FENCE) != 1:
        raise ValueError("exit stop and NIC DISABLED reason=exit latch=software-disabled rx-tx-stop=requested bme-readback=clear are not consecutive after ABSD BOOT OK")
    controllers = [m.group(1) for line in lines if (m := CONTROLLER.fullmatch(line))]
    if len(controllers) != 1 or controllers[0] != found.group(1):
        raise ValueError(f"exit stop names {found.group(1)}, the boot's NIC controller is {controllers}")
    later = [line for line in lines[end + 1:] if CASE.match(line)]
    if later:
        raise ValueError(f"case output after the exit stop: {later[0]!r}")
    return "\n".join(lines[:stop-1] + lines[end + 1:])


def self_test():
    stop = ("DMA STOP pci=00:03.0 path=e1000-exit outcome=stop-unconfirmed bme=clear "
            "r4=attempted-unconfirmed step=device-stop")
    nic = "NIC CONTROLLER pci=00:03.0 vendor=8086 device=100e mac=52:54:00:12:34:56"
    good = "\n".join([nic, "NIC PROBE OK", "NET WORKLOAD OK", BOOT, FENCE, stop, EXIT, ""])
    assert "NIC DISABLED" not in body(good)
    later_device = "DMA STOP pci=00:05.0 path=virtio-blk-exit outcome=stopped-settled"
    assert body(good + later_device + "\n").endswith(later_device + "\n")
    negatives = {
        "missing fence": good.replace(FENCE, ""),
        "false idle": good.replace("stop-unconfirmed", "stopped-device-reported"),
        "missing pair": "\n".join([nic, "NIC PROBE OK", BOOT, ""]),
        "missing stop": "\n".join([nic, BOOT, EXIT, ""]),
        "missing exit": "\n".join([nic, BOOT, stop, ""]),
        "before boot ok": "\n".join([nic, stop, EXIT, BOOT, ""]),
        "reversed": "\n".join([nic, BOOT, EXIT, stop, ""]),
        "separated": "\n".join([nic, BOOT, stop, "X", EXIT, ""]),
        "repeated exit": good + EXIT + "\n",
        "repeated stop": good + stop + "\n",
        "old outcome": good.replace("stop-unconfirmed", "blocked-unresolved"),
        "old exit": good.replace(EXIT, EXIT_PREFIX),
        "unconfirmed tx": good.replace(EXIT, EXIT + " tx=outcome-unknown"),
        "device reported": good.replace("stop-unconfirmed", "stopped-device-reported"),
        "confirmed outcome": good.replace("stop-unconfirmed", "stopped-settled"),
        "bme on": good.replace("bme=clear", "bme=on"),
        "other reason": good.replace("reason=exit", "reason=tx-timeout"),
        "other function": good.replace("DMA STOP pci=00:03.0", "DMA STOP pci=00:05.0"),
        "no controller line": good.replace(nic + "\n", ""),
        "second controller": nic.replace("00:03.0", "00:05.0") + "\n" + good,
        "nic stats after": good + "NIC STATS rx_frames=1 rx_refused=0 rx_missed=0 tx_frames=1 tx_refused=0 tx_errors=0 flags=1\n",
        "workload after": good + "NET WORKLOAD FAILED\n",
    }
    for label, text in negatives.items():
        try:
            body(text)
        except ValueError:
            continue
        raise SystemExit(f"negative survived: {label}")
    print(f"NIC EXIT STOP ORACLE OK controls={len(negatives)}")


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    try:
        text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
        result = body(text)
    except ValueError as error:
        raise SystemExit(f"{sys.argv[1]}: {error}")
    with open(sys.argv[2], "w", encoding="utf-8") as out:
        out.write(result)


if __name__ == "__main__":
    main()
