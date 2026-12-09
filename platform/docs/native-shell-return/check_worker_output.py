"""Match markers in the framed worker output of native smoke logs."""

import argparse
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from absd_try import CHUNK, Refused, decode_console


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--require", metavar="MARKER", help="require this literal text in each log")
    mode.add_argument("--reject", metavar="PATTERN", help="reject a regex hit in any log")
    parser.add_argument("logs", nargs="+", type=Path)
    args = parser.parse_args()
    pattern = re.compile(args.reject if args.reject is not None else re.escape(args.require))

    for path in args.logs:
        try:
            raw = path.read_bytes()
            streams = decode_console(raw)
            # The live decoder ignores partial frames. A reaped capture
            # with a recognizable but malformed chunk must refuse.
            if len(re.findall(rb"^EXTERNAL OUTPUT CHUNK\b", raw, re.M)) != len(CHUNK.findall(raw)):
                raise ValueError("malformed worker output chunk")
        except (OSError, Refused, ValueError) as error:
            print(f"{path}: {error}", file=sys.stderr)
            return 1

        matches = [line for stream in streams for line in stream.split("\n") if pattern.search(line)]
        for line in matches:
            print(f"{path}: {line}")
        if args.require is not None and not matches:
            print(f"{path}: missing framed marker {args.require!r}", file=sys.stderr)
            return 1
        if args.reject is not None and matches:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
