"""Canonical sshd J1 record parser shared by operator and projection observers."""
import re

J1_RECORD = re.compile(rb"J1 ([0-9a-f]{32}) (\d+) (\d+) ([0-7]) (\S+) (\d+) (\d+) (?:\[suppressed=\d+\] )?"
                       rb"pid=(\d+) stream=(stdout|stderr|lifecycle)(?: (.*))?")

def service_lines(export, source):
    """(lines, last sequence) of one service's J1 export: each line
    whole, rejoined per (boot, pid, stream), with the sequence and PID of
    the record that ended it. Anything but the selected service refuses."""
    pending, lines, last = {}, [], 0
    for raw in export.split(b"\n"):
        if not raw:
            continue
        m = J1_RECORD.fullmatch(raw)
        if m is None or m.group(5) != source:
            raise ValueError(f"not a J1 selected-service record: {raw[:160]!r}")
        seq, stream = int(m.group(2)), m.group(9).decode()
        last = max(last, seq)
        text = re.sub(rb"\\x([0-9a-fA-F]{2})", lambda g: bytes([int(g.group(1), 16)]), m.group(10) or b"")
        if stream == "lifecycle":
            lines.append((seq, int(m.group(8)), stream, text.decode("latin-1")))
            continue
        key = (m.group(1), m.group(8), stream)
        *done, pending[key] = (pending.get(key, b"") + text).split(b"\n")
        lines += [(seq, int(m.group(8)), stream, line.decode("latin-1")) for line in done]
    lines.sort(key=lambda line: line[0])
    return lines, last



def sshd_lines(export):
    """Canonical sshd view, preserving the original three-field tuples."""
    lines, last = service_lines(export, b"service.sshd")
    return [(seq, stream, line) for seq, pid, stream, line in lines], last
