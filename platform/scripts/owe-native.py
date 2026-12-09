#!/usr/bin/env python3
import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys
import time

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
import absd_inputs
import kernel_artifacts

spec = importlib.util.spec_from_file_location("operator_matrix", here / "operator-matrix.py")
om = importlib.util.module_from_spec(spec)
spec.loader.exec_module(om)

FAULT_MARKER = "fault fixture: one kill requested after ready and flushed acquisition"
REMAINING = "level 3 service/filesystem/device obligations, operation/subject queries, custody across exit/cancel/revocation, independent witnesses"


def utils_identity():
    command = (
        "root=$1; . \"$2\"; "
        "printf '%s\\n%s\\n%s\\n' \"$ABSD_UTILS_COMMIT\" \"$ABSD_UTILS_TREE\" \"$ABSD_UTILS_SOURCE\""
    )
    output = subprocess.check_output(
        ["/bin/sh", "-ec", command, "sh", str(om.oi.ROOT), str(om.oi.ROOT / "scripts/inputs.sh")],
        text=True,
    ).splitlines()
    if len(output) != 3:
        raise ValueError("utils identity is incomplete")
    commit, tree, source = output
    if not source:
        # git -C "" would read whatever checkout the caller happens to be in.
        raise ValueError("no utils input is declared: set ABSD_UTILS_SOURCE")
    actual_commit = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    actual_tree = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD^{tree}"], text=True).strip()
    if (commit, tree) != (actual_commit, actual_tree):
        raise ValueError(f"utils source is not {commit} with tree {tree}")
    return commit, tree


class OweMatrix(om.OperatorMatrix):
    def record_command(self, name, command):
        rc, out, err = self.ssh(command, timeout=120)
        self.out.mkdir(parents=True, exist_ok=True)
        stdout = self.out / f"{name}.stdout"
        stderr = self.out / f"{name}.stderr"
        stdout.write_bytes(out)
        stderr.write_bytes(err)
        record = {
            "command": command,
            "rc": rc,
            "stdout": str(stdout),
            "stdout_sha256": hashlib.sha256(out).hexdigest(),
            "stderr": str(stderr),
            "stderr_sha256": hashlib.sha256(err).hexdigest(),
        }
        (self.out / f"{name}.command.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        if not hasattr(self, "command_evidence"):
            self.command_evidence = []
        self.command_evidence.append(record)
        return rc, out, err

    def query(self, fault=False):
        rc, out, err = self.record_command("owe-logd", "/bin/owe logd")
        coherent = ((rc == 0 and b"State: SETTLED" in out)
                    or (rc == 1 and b"State: OUTSTANDING" in out)
                    or (fault and rc == 2 and b"State: UNKNOWN" in out))
        self.check("ordinary owe reports evidenced obligations at the retained sample",
                   coherent
                   and b"scope=sampled collector_generation journal durability; not a census of all filesystem/device obligations" in out
                   and b"historical=true" in out
                   and b"settlement=component-reported FSD sync" in out
                   and b"independent_effect_witness=not-established" in out,
                   f"rc={rc} out={out!r} err={err!r}")
        rc, out, err = self.record_command("owe-nofs", "nofs /bin/owe logd")
        self.check("NoFS is UNKNOWN and never settled or outstanding", rc == 2
                   and b"State: UNKNOWN" in out
                   and b"State: SETTLED" not in out
                   and b"State: OUTSTANDING" not in out,
                   f"rc={rc} out={out!r} err={err!r}")
        rc, out, err = self.record_command("owe-man", "man owe")
        self.check("owe(1) names level 2 and the broader remaining destination", rc == 0
                   and b"Level 2" in out and b"Level 3" in out and b"broader destination" in out,
                   f"rc={rc} out={out!r} err={err!r}")
        print(f"OWE LOGD LEVEL 2 remaining={REMAINING}")

    def build_fault_image(self):
        fault_out = self.work / "operator-logd-fault"
        shutil.copytree(self.out, fault_out)
        cpus = om.oi.operator_cpus.profile()
        options = om.oi.OPERATOR_OPTIONS + (f" smp-operator={cpus}" if cpus > 1 else "")
        iso = om.oi.kernel_iso(
            self.kernel, 0, om.oi.ROOT / "sshd.elf", options=options,
            server=om.oi.ROOT / "absd-fsd.elf", work=self.work,
            operator_smp=cpus > 1, logger=om.oi.ROOT / "absd-logd.elf",
            logd_fault="1",
        )
        shutil.copyfile(iso, fault_out / om.oi.ISO)
        kernel_artifacts.copy_sidecars(iso, fault_out / om.oi.ISO)
        digest = hashlib.sha256((fault_out / om.oi.ISO).read_bytes()).hexdigest()
        manifest = (fault_out / "MANIFEST").read_text().splitlines()
        manifest = [line for line in manifest
                    if not line.startswith(("iso ", "logd_fault", "iso_sha256"))]
        manifest += ["logd_fault=1", f"iso_sha256 {digest}"]
        (fault_out / "MANIFEST").write_text("\n".join(manifest) + "\n")
        self.out = fault_out
        return fault_out

    def await_fault_restart(self, timeout=120):
        before_fault = self.boot.text().split(FAULT_MARKER, 1)[0]
        initial = set(re.findall(r"LOGD READY[^\n]*collector_pid=Some\((\d+)\)", before_fault))
        self.check("the fault run has an initial logd incarnation", bool(initial), self.boot.text()[-2000:])
        self.boot.await_text(re.escape(FAULT_MARKER))
        deadline = time.monotonic() + timeout
        while True:
            text = self.boot.text()
            marker = text.find(FAULT_MARKER)
            following = text[marker + len(FAULT_MARKER):] if marker >= 0 else ""
            ready = re.findall(r"LOGD READY[^\n]*collector_pid=Some\((\d+)\)", following)
            distinct = [pid for pid in ready if pid not in initial]
            if distinct:
                return distinct[0]
            if time.monotonic() >= deadline:
                self.check("a distinct LOGD READY follows the actual fault", False,
                           f"initial={sorted(initial)} following={following!r}")
            time.sleep(0.25)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", required=True)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--qemu", default=om.oi.QEMU)
    parser.add_argument("--receipt")
    parser.add_argument("--logd-fault", action="store_true")
    args = parser.parse_args()
    if absd_inputs.is_kernel_source(args.kernel):
        raise SystemExit("refusing the canonical kernel checkout")
    work = pathlib.Path(args.work).resolve()
    if work.exists() and any(work.iterdir()):
        raise SystemExit("owe native requires a fresh work directory")
    work.mkdir(parents=True, exist_ok=True)
    matrix = OweMatrix(args, work)
    receipt = {}
    try:
        utils_commit, utils_tree = utils_identity()
        matrix.build_image()
        if args.logd_fault:
            matrix.build_fault_image()
        matrix.start()
        matrix.serving()
        matrix.host_key()
        if args.logd_fault:
            receipt["replacement_collector_pid"] = matrix.await_fault_restart()
        matrix.query(fault=args.logd_fault)
        matrix.shutdown()
        receipt.update({
            "status": "OWE LOGD LEVEL 2",
            "remaining": REMAINING,
            "logd_fault": "1" if args.logd_fault else "0",
            "kernel": om.oi.identity(matrix.kernel),
            "platform": om.oi.identity(om.oi.ROOT),
            "utils": utils_commit,
            "utils_tree": utils_tree,
            "iso_sha256": hashlib.sha256((matrix.out / om.oi.ISO).read_bytes()).hexdigest(),
            "image_sha256": hashlib.sha256((matrix.out / om.oi.IMAGE).read_bytes()).hexdigest(),
            "console_sha256": hashlib.sha256(matrix.boot.console.read_bytes()).hexdigest(),
            "command_evidence": matrix.command_evidence,
            "output": str(matrix.out),
        })
    except (om.sm.Failed, subprocess.CalledProcessError, OSError, ValueError) as error:
        print(f"OWE NATIVE FAILED: {error}", file=sys.stderr)
        if matrix.boot:
            print(matrix.boot.text()[-3000:], file=sys.stderr)
        raise SystemExit(1)
    finally:
        if matrix.boot:
            matrix.boot.kill()
    if args.receipt:
        pathlib.Path(args.receipt).write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"OWE NATIVE OK checks={matrix.checks}")


if __name__ == "__main__":
    main()
