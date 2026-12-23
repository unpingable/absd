#!/usr/bin/env python3
"""Run the shared native session Command construction with host child processes.

FSD binding and native process authority are covered by the FSD tests and served
run, not by this host command adapter.
"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    source = (ROOT / "served/src/absd.rs").read_text()
    start = source.index("        let initial_cwd = self.config.initial_cwd(command);")
    end = source.index("        Ok((Prepared {", start)
    # Exact Command construction from prepare_session, shared by SSH and local
    # login and by the synchronous and resumable (#234) starts.
    body = source[start:end] + "        let spawned = command.spawn();\n"
    fixture = (ROOT / "tests/fixtures/session_environment.rs").read_text()
    proof = work / "proof.rs"
    proof.write_text(fixture.replace("/* NATIVE_COMMAND_CONSTRUCTION */", body))
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test", str(proof),
                    "-o", str(work / "proof")], check=True)
    # Control only the proof child's inherited environment, never the host's.
    # Missing native HOME initialization must not accidentally pass because of
    # the developer's existing HOME. All cwd values are private host fixtures;
    # Config's actual Shell/SFTP/Exec mapping is tested in ssh/src/main.rs.
    # Every invocation owns a fresh private directory, even when --work is
    # reused. The proof creates only these fixture directories and child output;
    # retain the generated proof/logs and retire the empty directories afterward.
    with tempfile.TemporaryDirectory(prefix="fixture-", dir=work) as fixture_root:
        env = {**os.environ, "HOME": str(work / "hostile-inherited-home"),
               "TERM": "hostile-inherited-term", "ABSD_SESSION_FIXTURE_ROOT": fixture_root}
        subprocess.run([str(work / "proof"), "--nocapture"], env=env,
                       check=True, timeout=15)


if __name__ == "__main__":
    main()
