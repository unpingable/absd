#!/usr/bin/env python3
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import restricted_input


def main():
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in ("carry", "require"):
        raise SystemExit("usage: carry-restricted-input.py carry|require ARTIFACT")
    path = pathlib.Path(sys.argv[2])
    if sys.argv[1] == "carry":
        path.write_bytes(restricted_input.carry_marker(path.read_bytes()))
    try:
        restricted_input.require_l2_path(path)
    except restricted_input.Refused as error:
        raise SystemExit(str(error))
    print(f"RESTRICTED INPUT MARKER OK {path}")


if __name__ == "__main__":
    main()
