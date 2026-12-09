#!/usr/bin/env python3
"""Guest proof for the runtime launch profile and its no-profile control."""

import argparse
import importlib.util
import pathlib
import re
import sys

here = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("exec_matrix", here / "exec-matrix.py")
em = importlib.util.module_from_spec(spec)
spec.loader.exec_module(em)


class ExecMemoryMatrix(em.Matrix):
    def files(self):
        consumer = (self.commands / "exec-memory").read_bytes()
        return [
            ("/bin/exec-probe", self.probe.read_bytes()),
            ("/runtime/exec-memory", consumer),
            ("/bin/exec-memory", consumer),
        ]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--importer", required=True)
    parser.add_argument("--probe", required=True)
    parser.add_argument("--commands", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--qemu", required=True)
    args = parser.parse_args()
    args.expected = ""
    matrix = ExecMemoryMatrix(args)
    image = matrix.work / "exec-memory.img"
    with open(image, "wb") as handle:
        handle.truncate(em.IMAGE_BYTES)
    matrix.install(image, matrix.files())
    status, serial, captured = matrix.boot("exec-memory", 4, image, b"exec-memory\n", matrix.probe)
    text = serial.decode(errors="replace")
    (matrix.work / "exec-memory.captured.txt").write_text(captured)
    em.require(status == 3, f"exec-memory boot status {status}\n{captured}")
    em.require("EXECMEM PROFILE path=/runtime/exec-memory status=0 text=EXECMEM OK cycles=2\n" in captured,
               f"missing runtime-profile success:\n{captured}")
    em.require("EXECMEM PROFILE path=/bin/exec-memory status=0 text=EXECMEM REFUSED authority=-1\n" in captured,
               f"missing no-profile refusal:\n{captured}")
    em.require("EXECMEM SPAWN REFUSAL status=0 text=EXECMEM SPAWN REFUSED kind=PermissionDenied\n" in captured,
               f"missing non-holder spawn refusal:\n{captured}")
    em.require(re.search(r"^DURABLE status=0 frames=0 processes=0 cells=0 pipes=0 ", text, re.M),
               f"nonzero terminal accounting:\n{text}")
    em.require(len(re.findall(r"^SPAWN OK pid=\d+ parent=\d+ program=image$", text, re.M)) == 3,
               f"expected three launcher/consumer image spawns and no fourth:\n{text}")
    print("EXEC MEMORY PROFILE OK runtime=pass ordinary=rights-refused frames=0 processes=0 cells=0 pipes=0")


if __name__ == "__main__":
    main()
