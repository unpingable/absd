#!/usr/bin/env python3
"""ADVISORY: a cheap pre-freeze sanity check of the W4 packets' launch limits, from their source.

It is not the guarantee. Source patterns cannot bind what bash or the driver will evaluate; the
binding is adjudicate.py, run by the launcher after the route: it refuses unless the receipt's window is
456 s, absd-run's own receipt shows timeout=11700 and the exact driver command, and the booted profile matches.

Usage: freeze_check.py --kernel REV --platform REV --mode0 PACKET_DIR --mode1 PACKET_DIR

For each packet: every PACKET.sha256 entry matches, and it covers workflow-driver, boot-gate.py,
acquisition.py, claim.py and launch_settings.py; run-native-host.sh is present, runs launch_settings.py
and hands "$control/workflow-driver" to the route; that driver passes window_seconds=456 to
acquisition.acquire and the route line sets ABSD_TIMEOUT=11700 (read from the files, not the constants);
the boot gate and driver both require the packet's mode; the boot gate pins exactly the given pair;
the launcher pins the integrated route (absd-run, inner.sh, IMAGE.pin) that adjudicate.py requires.
A frozen packet's PASS credits only claim.CREDITED, never claim.NOT_CREDITED.
"""
import argparse
import hashlib
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import adjudicate
import launch_settings

WINDOW = 456
ROUTE_TIMEOUT = 11700
COVERED = ("workflow-driver", "boot-gate.py", "acquisition.py", "adjudicate.py", "claim.py", "launch_settings.py")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest(packet):
    entries = {}
    for line in (packet / "PACKET.sha256").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        if match is None or match[2] in entries:
            raise ValueError(f"malformed PACKET.sha256 line: {line!r}")
        entries[match[2]] = match[1]
    for name, digest in entries.items():
        if sha(packet / name) != digest:
            raise ValueError(f"{name} does not match PACKET.sha256")
    missing = [name for name in COVERED if name not in entries]
    if missing:
        raise ValueError(f"PACKET.sha256 does not cover {', '.join(missing)}")
    return entries


def invoked(packet):
    text = (packet / "run-native-host.sh").read_text()
    logical = text.replace("\\\n", " ").splitlines()
    route = [line for line in logical if '"$route" "$job"' in line and not line.lstrip().startswith("#")]
    if len(route) != 1 or '"$control/workflow-driver" "$control/boot-gate.py"' not in route[0]:
        raise ValueError("launcher route does not invoke the packet's workflow-driver and boot-gate.py")
    check = "python3 -B -I launch_settings.py . || exit 65"
    if check not in text or text.index(check) > text.index("flock -n 9"):
        raise ValueError("launcher does not check its launch settings before the lease")


def route_pins(packet):
    text = (packet / "run-native-host.sh").read_text()
    pins = dict(
        route=re.findall(r'([0-9a-f]{64}) "\$route"', text),
        inner=re.findall(r'([0-9a-f]{64}) "\$root/container-route/inner\.sh"', text),
        image=re.findall(r'container-route/IMAGE\.pin"\) == ([0-9a-f]{64}) ', text),
    )
    for key, found in pins.items():
        expected = adjudicate.REQUIRED_ROUTE[key].split()[-1]
        if found != [expected]:
            raise ValueError(f"launcher pins {key} {found}, need the integrated {expected}")
    return pins["route"][0]


def mode(packet):
    gate = set(re.findall(r'built_fsd_accounted\([^)]*\) == "([01])"', (packet / "boot-gate.py").read_text()))
    driver = set(re.findall(r'^MODE = "([01])"$', (packet / "workflow-driver").read_text(), re.M))
    if len(gate) != 1 or gate != driver:
        raise ValueError(f"boot gate {sorted(gate)} and driver {sorted(driver)} disagree on the profile")
    return gate.pop()


def pair(packet):
    text = (packet / "boot-gate.py").read_text()
    kernel = re.findall(r'source\(KERNEL\)\["revision"\] == "([0-9a-f]{40})"', text)
    platform = re.findall(r'source\(PLATFORM\)\["revision"\] == "([0-9a-f]{40})"', text)
    if len(kernel) != 1 or len(platform) != 1:
        raise ValueError("boot gate does not pin exactly one kernel and one platform revision")
    return kernel[0], platform[0]


def check(packet, expected_mode, kernel, platform):
    packet = Path(packet)
    entries = manifest(packet)
    invoked(packet)
    route = route_pins(packet)
    settings, _ = launch_settings.effective(packet)
    if settings != dict(window_seconds=WINDOW, absd_timeout=ROUTE_TIMEOUT):
        raise ValueError(f"launch settings {settings}, need window_seconds={WINDOW} absd_timeout={ROUTE_TIMEOUT}")
    found = mode(packet)
    if found != expected_mode:
        raise ValueError(f"packet runs profile {found}, expected mode{expected_mode}")
    if pair(packet) != (kernel, platform):
        raise ValueError(f"boot gate pins {pair(packet)}, expected ({kernel}, {platform})")
    return dict(mode=found, **settings, driver_sha256=entries["workflow-driver"],
                launcher_sha256=sha(packet / "run-native-host.sh"), route_sha256=route)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("--kernel", "--platform", "--mode0", "--mode1"):
        parser.add_argument(name, required=True)
    args = parser.parse_args(argv[1:])
    if not all(re.fullmatch(r"[0-9a-f]{40}", rev) for rev in (args.kernel, args.platform)):
        print("FREEZE ADVISORY REFUSED: --kernel and --platform must be full revisions")
        return 1
    if Path(args.mode0).resolve() == Path(args.mode1).resolve():
        print("FREEZE ADVISORY REFUSED: one packet given for both modes")
        return 1
    ok = True
    for expected, packet in (("0", args.mode0), ("1", args.mode1)):
        try:
            result = check(packet, expected, args.kernel, args.platform)
        except (OSError, ValueError, AttributeError, SyntaxError) as error:
            print(f"FREEZE ADVISORY REFUSED mode{expected} {packet}: {error}")
            ok = False
        else:
            print(f"FREEZE ADVISORY OK mode{expected} " + " ".join(f"{key}={value}" for key, value in result.items()))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
