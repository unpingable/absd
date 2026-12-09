#!/usr/bin/env python3
"""Report settled terminal samples and bound the display IRQ-off intervals."""

import argparse
from pathlib import Path
import re
import statistics


def require(predicate, reason):
    if not predicate:
        raise SystemExit(f"INDETERMINATE: {reason}")


OPERATIONS = ("open", "mask", "close")
PARTS = ("head", "middle", "tail", "min")
ROWS = {"open", "info", "present", "mask", "restore", "clear", "close"} | {
    f"{op}-{part}" for op in OPERATIONS for part in PARTS
}
IRQ_OFF_ROWS = {f"{op}-irq-off" for op in OPERATIONS}
CLOSE_ROWS = {"close", "close-irq-off"} | {f"close-{part}" for part in PARTS}
OPEN_STAMPS = (
    "open-body-start-tsc", "open-first-before-tsc", "open-first-after-tsc",
    "open-last-before-tsc", "open-last-after-tsc", "open-body-end-tsc",
)


def read_rows(path, expected, marker):
    require(path.is_file(), f"missing {path.name}")
    rows = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        require(len(fields) == 3 and all(re.fullmatch(r"[0-9]+", word) for word in fields[1:]),
                f"malformed kernel timing row: {line!r}")
        op, count, cycles = fields
        require(op not in rows, f"duplicate {op} sample")
        rows[op] = (int(count), int(cycles))
    binding = rows.pop(marker, None)
    require(binding is not None and min(binding) > 0, f"invalid {marker} binding")
    require(set(rows) == expected, f"incomplete {marker} timing samples")
    for op, (count, cycles) in rows.items():
        require((count == 0) == (cycles == 0), f"inconsistent {op} counter")
    return rows, binding


def settlement(serial, binding):
    turn, calls = binding
    marker = f"MWM DISPLAY END turn={turn} calls={calls}\n".encode()
    matches = list(re.finditer(rb"^" + marker, serial, re.M))
    require(len(matches) == 1, "stopped settlement must occur exactly once")
    return matches[0].end()


def call_cycles(serial, op):
    return [int(cycles) for cycles in re.findall(
        rb"^MWM IRQ CALL " + op.encode() + rb" ([1-9][0-9]*)$", serial, re.M,
    )]


def open_bound(rows, close, serial, inclusive, hz):
    stamps = [close[name] for name in OPEN_STAMPS]
    require(all(rows[name] == close[name] for name in OPEN_STAMPS),
            "open timestamps changed between captures")
    require(all(rows[name] == close[name] for name in
                ("open-head", "open-middle", "open-tail", "open-min", "open-irq-off")),
            "open interval samples changed between captures")
    require(all(count == 1 for count, _ in stamps), "expected one open kernel timestamp per edge")
    body_start, first_before, first_after, last_before, last_after, body_end = (
        stamp for _, stamp in stamps
    )
    markers = re.findall(rb"^MWM IRQ OPEN TSC[^\n]*$", serial, re.M)
    require(len(markers) == 1, "expected one open userspace timestamp pair")
    match = re.fullmatch(rb"MWM IRQ OPEN TSC ([1-9][0-9]*) ([1-9][0-9]*)", markers[0])
    require(match is not None, "malformed open userspace timestamp pair")
    user_start, user_end = map(int, match.groups())
    require(user_start < body_start < first_before < first_after
            < last_before < last_after < body_end < user_end,
            "open timestamps out of order")
    require(user_end - user_start == inclusive and body_end - body_start == close["open"][1]
            and first_after - body_start == close["open-head"][1]
            and body_end - last_before == close["open-tail"][1]
            and close["open-middle"][1] <= last_after - first_before,
            "open timestamps disagree with elapsed counters")
    head = first_after - user_start
    tail = user_end - last_before
    factor = 1000 / hz
    print(f"open edges: BSP TSC, entry overhead {(body_start - user_start) * factor:.4f} ms, "
          f"return overhead {(user_end - body_end) * factor:.4f} ms, "
          f"head/tail bounds {head * factor:.4f}/{tail * factor:.4f} ms, "
          f"inclusive elapsed {inclusive * factor:.4f} ms")
    prefix, suffix = first_before - body_start, body_end - last_after
    require(close["open-irq-off"][1] >= max(prefix, suffix),
            "open measured maximum excludes a disabled body edge")
    print(f"open within-body prefix/suffix: {prefix * factor:.4f}/{suffix * factor:.4f} ms")
    return max(head, close["open-middle"][1], tail)


def measure_display(args, rows, bound_serial, complete, settled, hz):
    close, closed = read_rows(args.run / "timing-close.txt", rows.keys(), "closed")
    stable_end = settlement(complete, closed)
    require(closed[0] >= settled[0] and closed[1] >= settled[1] and stable_end >= len(bound_serial),
            "close capture precedes survivor capture")
    require(all(rows[op] == (0, 0) for op in CLOSE_ROWS & rows.keys()),
            "close samples were present in the survivor cut")
    require(close["close"][0] == 1 and close["clear"][0] > rows["clear"][0],
            "missing last-writer clear")
    require(closed[1] == sum(close[op][0] for op in ("open", "present", "mask")),
            "final display settlement disagrees with kernel call count")
    require(close["open"] == rows["open"] and close["mask"][0] >= rows["mask"][0]
            and close["clear"][0] == close["open"][0] + close["mask"][0] + 1,
            "final clear count disagrees with open, masks and last-writer close")
    for name, (count, cycles) in rows.items():
        if name in OPEN_STAMPS:
            continue
        later_count, later_cycles = close[name]
        require(later_count >= count, f"{name} count went backward")
        if not name.endswith("-min"):
            require(later_cycles >= cycles, f"{name} maximum went backward")
    inclusive = {op: call_cycles(complete[:stable_end], op) for op in ("open", "mask")}
    inclusive["close"] = call_cycles(complete[stable_end:], "close")
    require(len(call_cycles(complete, "close")) == 1, "expected one close return marker")
    overruns = []
    wide_bounds = []
    for op in OPERATIONS:
        count, max_body = close[op]
        head, middle, tail, (min_count, min_body) = [close[f"{op}-{part}"] for part in PARTS]
        require(count == len(inclusive[op]) == min_count and count > 0 and min_body <= max_body,
                f"{op} kernel and inclusive samples disagree")
        require(max(inclusive[op]) >= max_body and min(inclusive[op]) >= min_body,
                f"{op} body lies outside its inclusive interval")
        # Each 768-row after-clear has 47 pulses, hence 46 middle intervals.
        expected = (count, count * 46, count) if args.variant == "after" else (count, 0, 0)
        require((head[0], middle[0], tail[0]) == expected, f"{op} interrupt interval coverage")
        if args.variant == "before":
            require(head[1] == max_body, f"{op} baseline interval does not cover the whole body")
        longest = max(head[1], middle[1], tail[1])
        require(longest <= max_body, f"{op} interval lies outside its dispatch body")
        measured = longest  # Before the pulses were added, the whole body ran with IF clear.
        if args.variant == "after":
            measured_count, measured = close[f"{op}-irq-off"]
            require(measured_count == sum(expected), f"{op} measured IRQ-off interval coverage")
            require(measured <= longest, f"{op} measured IRQ-off maximum exceeds its bound")
        if op == "open" and args.variant == "after":
            upper = open_bound(rows, close, bound_serial, inclusive[op][0], hz)
        else:
            upper = longest + max(inclusive[op]) - min_body
        print(f"{op}: {count} samples, body max {max_body * 1000 / hz:.4f} ms, "
              f"head/middle/tail {head[1] * 1000 / hz:.4f}/{middle[1] * 1000 / hz:.4f}/"
              f"{tail[1] * 1000 / hz:.4f} ms, measured IRQ-off max {measured * 1000 / hz:.4f} ms, "
              f"inclusive bound {upper * 1000 / hz:.4f} ms")
        if measured * 500 >= hz:
            overruns.append(op)
        elif upper * 500 >= hz:
            wide_bounds.append(op)
    if args.variant == "before":
        require(overruns, "baseline did not reproduce an interrupts-off overrun")
        print("DISPLAY IRQ BASELINE OVERRUN " + ", ".join(overruns))
    else:
        if overruns:
            raise SystemExit("OVERRUN: measured IRQ-off window reached 2 ms for " + ", ".join(overruns))
        require(not wide_bounds, "2 ms bound reached for " + ", ".join(wide_bounds))
        print("DISPLAY IRQ PASS")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("run", type=Path)
    parser.add_argument("--variant", required=True, choices=("before", "after"))
    args = parser.parse_args()
    complete = (args.run / "serial.log").read_bytes()
    expected_rows = ROWS | IRQ_OFF_ROWS | set(OPEN_STAMPS) if args.variant == "after" else ROWS
    rows, settled = read_rows(args.run / "timing-kernel.txt", expected_rows, "settled")
    serial = complete[:settlement(complete, settled)]
    tx = {}
    for line in re.findall(rb"^MWM TIMING TX [^\n]+\n", serial, re.M):
        sample = re.fullmatch(
            rb"MWM TIMING TX sequence=(\d+) records=(\d+) cycles=(\d+)"
            rb"(?: prepare_cycles=(\d+) copy_cycles=(\d+) space_waits=(\d+))?\n", line,
        )
        require(sample, "malformed transport sample")
        seq, count, cycles = map(int, sample.groups()[:3])
        require(seq not in tx and count > 0 and cycles > 0,
                "duplicate or invalid transport sample")
        phases = None
        if sample.group(4) is not None:
            prepare, copy, waits = map(int, sample.groups()[3:])
            require(prepare > 0 and copy > 0 and prepare + copy < cycles,
                    f"inconsistent transport phase for frame {seq}")
            phases = (prepare, cycles - prepare - copy, copy, waits)
        require(phases is not None, f"missing transport phases for frame {seq}")
        tx[seq] = (count, cycles, phases)
    require(1 in tx, "missing first transport sample")

    keys = [(int(seq), int(byte)) for seq, byte in re.findall(
        rb"^MWM TIMING KEY sequence=(\d+) byte=(\d+)$", serial, re.M)]
    first = keys[:7]
    require([byte for _, byte in first] == list(b"hello-b"),
            "isolated hello-b keystrokes are missing")
    require(len({seq for seq, _ in first}) == 7 and all(seq in tx for seq, _ in first),
            "one presented terminal frame per keystroke was not measured")
    for seq, _ in first:
        require(re.search(rb"^MWM SESSION LEDGER client=0 [^\n]+ last=Some\("
                          + str(seq).encode() + rb"\)$", serial, re.M),
                f"keystroke frame {seq} lacks a present ledger")

    calibrations = re.findall(rb"^TIMER CALIBRATION [^\n]+ tsc_hz=(\d+)", serial, re.M)
    require(len(calibrations) == 1, "expected exactly one guest TSC calibration")
    hz = int(calibrations[0])
    require(hz > 0, "invalid TSC rate")

    def ms(cycles):
        return 1000 * cycles / hz

    print(f"Measured in development on larry KVM, TSC {hz} Hz")
    print(f"first full terminal frame: {tx[1][0]} records, {tx[1][0] * 256} bytes, {ms(tx[1][1]):.4f} ms")
    detailed = all(tx[seq][2] is not None for seq, _ in first)
    columns = " prepare-ms records-ms copy-ms space-waits" if detailed else ""
    print(f"key frame records bytes transport-ms{columns}")
    for seq, key in first:
        count, cycles, phases = tx[seq]
        extra = ""
        if detailed:
            prepare, delivery, copy, waits = phases
            extra = f" {ms(prepare):.4f} {ms(delivery):.4f} {ms(copy):.4f} {waits}"
        print(f"{chr(key)} {seq} {count} {count * 256} {ms(cycles):.4f}{extra}")
    key_ms = [ms(tx[seq][1]) for seq, _ in first]
    print(f"transport: median {statistics.median(key_ms):.4f} ms, max {max(key_ms):.4f} ms")
    require(b"MWM DISPLAY CACHE mode=write-combining\n" in serial, "WC was not adopted")
    presents = [(int(w), int(h), int(cycles)) for w, h, cycles in re.findall(
        rb"^MWM TIMING PRESENT width=(\d+) height=(\d+) cycles=(\d+)\n", serial, re.M)]
    require({(640, 24), (640, 16), (320, 40)} <= {(w, h) for w, h, _ in presents},
            "terminal and operator full-strip cases were not all observed")
    require(all(0 < w * h * 4 <= 64 * 1024 and cycles > 0 for w, h, cycles in presents),
            "invalid inclusive present sample")
    biggest_bound = max(cycles for _, _, cycles in presents)
    print(f"present inclusive trap bound: {len(presents)} samples, max {ms(biggest_bound):.4f} ms")

    turn, calls = settled
    require(calls == sum(rows[op][0] for op in ("open", "present", "mask")),
            f"settled turn {turn} calls={calls} disagrees with kernel calls")
    require(rows["open"][0] == 1 and rows["info"][0] >= 1 and rows["mask"][0] >= 2
            and rows["clear"][0] == rows["open"][0] + rows["mask"][0]
            and rows["present"][0] >= 22 and rows["restore"] == (0, 0),
            "probe counters do not cover the intended calls")
    require(len(presents) == rows["present"][0],
            f"inclusive present coverage {len(presents)}/{rows['present'][0]}")
    print("Kernel dispatch or clear elapsed cycles, count, max-ms")
    for op in ("open", "info", "present", "mask", "clear"):
        count, cycles = rows[op]
        print(f"{op} {count} {ms(cycles):.4f}")
    measure_display(args, rows, serial, complete, settled, hz)


if __name__ == "__main__":
    main()
