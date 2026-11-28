#!/usr/bin/env python3
"""Exercise the actual retained/volatile logs readers and JSONL serialization on the host."""
from pathlib import Path
import os
import json
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def main():
    with tempfile.TemporaryDirectory(prefix='absd-logs-jsonl-') as work:
        fixture = Path(work)
        # Keep test-only JSON parsing out of other harnesses that include logs.rs.
        # The command source is copied verbatim; only the test module is appended.
        (fixture / 'logs.rs').write_bytes((ROOT / 'src/bin/logs.rs').read_bytes()
                                          + (ROOT / 'tests/fixtures/logs_jsonl.rs').read_bytes())
        # The volatile tests decode the shared kernel frame with the runtime's own decoder.
        (fixture / 'kernel_log_wire.rs').write_bytes((ROOT / 'runtime/src/kernel_log_wire.rs').read_bytes())
        (fixture / 'kernel-log-v1.hex').write_bytes((ROOT / 'tests/fixtures/kernel-log-v1.hex').read_bytes())
        manifest = ('[package]\nname="health-observation-host-tests"\n'
                    'version="0.1.0"\nedition="2024"\n[workspace]\n[dependencies]\n')
        for package, path in [('absd-fs', 'fs'), ('absd-fsd', 'fsd'), ('absd-release', 'release')]:
            manifest += package + '={path=' + json.dumps(str(ROOT / path)) + '}\n'
        manifest += ('sha2="0.10"\nserde_json="1.0"\n'
                     '[[bin]]\nname="logs-jsonl-fixture"\npath="logs.rs"\n')
        (fixture / 'Cargo.toml').write_text(manifest)
        (fixture / 'Cargo.lock').write_bytes((ROOT / 'tests/Cargo.lock').read_bytes())
        env = dict(os.environ)
        env.pop('RUSTFLAGS', None)
        env.setdefault('CARGO_TARGET_DIR', str(Path(work) / 'target'))
        result = subprocess.run([
            'cargo', '+1.95.0', 'test', '--offline', '--locked',
            '--manifest-path', str(fixture / 'Cargo.toml'),
            '--target', 'x86_64-unknown-linux-gnu', '--bin', 'logs-jsonl-fixture',
            'jsonl_tests::', '--', '--nocapture',
        ], cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(result.stdout, end="")
        result.check_returncode()
        if not re.search(r"test result: ok\. [1-9][0-9]* passed; 0 failed", result.stdout):
            raise RuntimeError("logs JSONL tests did not execute")


if __name__ == '__main__':
    main()
