import contextlib
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("exec_memory_matrix", HERE / "exec-memory-matrix.py")
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)


class ExecMemoryMatrixTest(unittest.TestCase):
    def test_positive_control_constructs_and_accepts_complete_two_cycle_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            commands = root / "runtime"
            commands.mkdir()
            (commands / "exec-memory").write_bytes(b"consumer")
            (root / "kernel").mkdir()
            probe = root / "exec-probe.elf"
            probe.write_bytes(b"probe")
            importer = root / "fixture-import.elf"
            importer.write_bytes(b"importer")
            work = root / "work"
            argv = [
                "exec-memory-matrix.py",
                "--kernel", str(root / "kernel"),
                "--importer", str(importer),
                "--probe", str(probe),
                "--commands", str(commands),
                "--work", str(work),
                "--qemu", "qemu-system-x86_64",
            ]
            captured = (
                "EXECMEM PROFILE path=/runtime/exec-memory status=0 text=EXECMEM OK cycles=2\n"
                "EXECMEM PROFILE path=/bin/exec-memory status=0 text=EXECMEM REFUSED authority=-1\n"
                "EXECMEM SPAWN REFUSAL status=0 text=EXECMEM SPAWN REFUSED kind=PermissionDenied\n"
            )
            serial = (
                "SPAWN OK pid=2 parent=1 program=image\n"
                "SPAWN OK pid=3 parent=2 program=image\n"
                "SPAWN OK pid=4 parent=2 program=image\n"
                "DURABLE status=0 frames=0 processes=0 cells=0 pipes=0 \n"
            ).encode()
            boots = []

            def boot(self, name, step, image, input_bytes, worker):
                boots.append((name, step, input_bytes, worker))
                return 3, serial, captured

            output = io.StringIO()
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(matrix.ExecMemoryMatrix, "install", lambda *_: None), \
                    mock.patch.object(matrix.ExecMemoryMatrix, "boot", boot), \
                    contextlib.redirect_stdout(output):
                matrix.main()

            self.assertEqual(boots, [("exec-memory", 4, b"exec-memory\n", probe)])
            self.assertEqual(
                output.getvalue(),
                "EXEC MEMORY PROFILE OK runtime=pass ordinary=rights-refused "
                "frames=0 processes=0 cells=0 pipes=0\n",
            )
            self.assertEqual((work / "exec-memory.captured.txt").read_text(), captured)


if __name__ == "__main__":
    unittest.main()
