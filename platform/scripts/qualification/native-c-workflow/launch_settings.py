#!/usr/bin/env python3
"""Advisory pre-launch read of a packet's limits; the binding record is runtime() in the receipt.

Reading source cannot see what the shell or the driver will actually evaluate (a later assignment
wins), so the adjudicator binds the effective values the driver records at runtime instead.

Usage: launch_settings.py PACKET_DIR. PACKET_DIR holds the packet's own workflow-driver,
run-native-host.sh and acquisition.py. The interruption window is the window_seconds the driver
passes to acquisition.acquire; the route limit is ABSD_TIMEOUT on the launcher's route line.
Both must reach the packet's own acquisition.INTERRUPT_WINDOW_SECONDS and WORKFLOW_WALL_TIMEOUT.
"""
import ast
import importlib.util
from pathlib import Path
import re
import sys


def load_acquisition(packet):
    sys.path.insert(0, str(packet))
    try:
        spec = importlib.util.spec_from_file_location("packet_acquisition", packet / "acquisition.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(packet))


def driver_window(packet, acquisition):
    tree = ast.parse((packet / "workflow-driver").read_text())
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute) and node.func.attr == "acquire"
             and isinstance(node.func.value, ast.Name) and node.func.value.id == "acquisition"]
    if len(calls) != 1:
        raise ValueError("expected exactly one acquisition.acquire call in workflow-driver")
    window = [keyword.value for keyword in calls[0].keywords if keyword.arg == "window_seconds"]
    if len(window) != 1:
        raise ValueError("acquisition.acquire call has no single window_seconds")
    value = window[0]
    if isinstance(value, ast.Constant) and type(value.value) in (int, float):
        return value.value
    if (isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name)
            and value.value.id == "acquisition"):
        return getattr(acquisition, value.attr)
    raise ValueError("window_seconds is neither a number nor an acquisition constant")


def route_timeout(packet):
    lines = [line for line in (packet / "run-native-host.sh").read_text().splitlines()
             if '"$route"' in line and not line.lstrip().startswith("#")]
    found = [re.findall(r"(?:^|\s)ABSD_TIMEOUT=([0-9]+)(?=\s)", line) for line in lines]
    values = [int(value) for values in found for value in values]
    if len(values) != 1:
        raise ValueError("expected exactly one ABSD_TIMEOUT on the launcher's route line")
    return values[0]


def effective(packet):
    packet = Path(packet)
    acquisition = load_acquisition(packet)
    settings = dict(window_seconds=driver_window(packet, acquisition), absd_timeout=route_timeout(packet))
    required = dict(window_seconds=acquisition.INTERRUPT_WINDOW_SECONDS,
                    absd_timeout=acquisition.WORKFLOW_WALL_TIMEOUT)
    short = {name: (settings[name], required[name]) for name in settings if settings[name] < required[name]}
    return settings, short


def main(argv):
    if len(argv) != 2:
        print(__doc__.splitlines()[2], file=sys.stderr)
        return 64
    try:
        settings, short = effective(argv[1])
    except (OSError, ValueError, AttributeError, SyntaxError) as error:
        print(f"LAUNCH SETTINGS ADVISORY REFUSED: {error}")
        return 1
    for name, (value, required) in short.items():
        print(f"LAUNCH SETTINGS ADVISORY REFUSED: {name}={value} below {required}")
    if short:
        return 1
    print("LAUNCH SETTINGS ADVISORY OK " + " ".join(f"{name}={value}" for name, value in settings.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
