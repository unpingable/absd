#!/usr/bin/env python3
"""The existing SSH matrix (scripts/ssh-matrix.py, Linux target) with every
client connection carried by the ABSD-written TCP engine (#156 N2).

The Linux sshd listens on one loopback port; netstack's `tcp_bridge`
example listens on another and carries each connection across an
in-memory Ethernet wire: a native client
dials the ABSD engine (`NativeStack`), which accepts and serves it through
`absd_net::serve::Service` and relays to sshd. The matrix's ssh/sftp/scp
clients connect to the bridge, so every SSH byte crosses ABSD TCP.

  netstack-ssh-host-loop.py --sshd SSHD --bridge TCP_BRIDGE [--work DIR]
      [--client-engine absd] [--loss N --duplicate N --reorder N
      --corrupt N (per mille)] [--seed S] [matrix arguments]

Prints the matrix's own lines, then the bridge's counter line, then
`NETSTACK SSH HOST LOOP OK|FAILED`.
"""

import argparse
import importlib.util
import pathlib
import re
import signal
import subprocess
import sys
import tempfile
import time

here = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ssh_matrix", here / "ssh-matrix.py")
matrix = importlib.util.module_from_spec(spec)
sys.modules["ssh_matrix"] = matrix
spec.loader.exec_module(matrix)


class BridgedLinuxTarget(matrix.LinuxTarget):
    """sshd on `sshd_port`; clients reach it through the bridge on `port`."""

    def __init__(self, binary, bridge, bridge_args):
        super().__init__(binary)
        self.bridge = bridge
        self.bridge_args = bridge_args
        self.bridge_proc = None
        self.sshd_port = None

    def setup(self, work, authorized):
        super().setup(work, authorized)
        self.sshd_port = matrix.free_port()

    def start(self, fresh=False, regenerate=False):
        client_port = self.port
        self.port = self.sshd_port
        try:
            result = super().start(fresh=fresh, regenerate=regenerate)
        finally:
            self.port = client_port
        if self.bridge_proc is None or self.bridge_proc.poll() is not None:
            self.bridge_log = open(self.work / "bridge.log", "xb")
            self.bridge_proc = subprocess.Popen(
                [str(self.bridge), "--listen", str(self.port), "--forward", str(self.sshd_port),
                 *self.bridge_args],
                stdout=self.bridge_log, stderr=self.bridge_log, start_new_session=True)
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if b"TCP BRIDGE READY" in (self.work / "bridge.log").read_bytes():
                    break
                if self.bridge_proc.poll() is not None:
                    raise matrix.Failed("tcp_bridge exited at start")
                time.sleep(0.05)
            else:
                raise matrix.Failed("tcp_bridge did not start")
        return result

    def stop_bridge(self):
        if self.bridge_proc and self.bridge_proc.poll() is None:
            self.bridge_proc.send_signal(signal.SIGTERM)
            self.bridge_proc.wait(timeout=10)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sshd", required=True)
    ap.add_argument("--bridge", required=True)
    ap.add_argument("--work")
    ap.add_argument("--client-engine", default="absd", choices=["absd"])
    for name in ("loss", "duplicate", "reorder", "corrupt"):
        ap.add_argument(f"--{name}", type=int, default=0)
    ap.add_argument("--seed", type=int, default=0x01565EED)
    args = ap.parse_args()
    work = pathlib.Path(args.work or tempfile.mkdtemp(prefix="netstack-ssh-"))
    work.mkdir(parents=True, exist_ok=True)
    if (work / "bridge.log").exists() or (work / "sshd.log").exists():
        ap.error("use a fresh work directory for each bridge run")
    bridge_args = ["--client-engine", args.client_engine, "--seed", str(args.seed)]
    for name in ("loss", "duplicate", "reorder", "corrupt"):
        bridge_args += [f"--{name}", str(getattr(args, name))]
    target = BridgedLinuxTarget(pathlib.Path(args.sshd), pathlib.Path(args.bridge), bridge_args)
    m = matrix.Matrix(target, work)
    ok = False
    try:
        m.run()
        ok = True
    except matrix.InvalidCalibration as e:
        print(f"SSH MATRIX INVALID: {e}", file=sys.stderr)
    except matrix.Failed as e:
        print(f"SSH MATRIX FAILED: {e}", file=sys.stderr)
    finally:
        target.stop()
        target.stop_bridge()
    log = (work / "bridge.log").read_text(errors="replace") if (work / "bridge.log").exists() else ""
    ready = re.findall(r"TCP BRIDGE READY.*", log)
    print(ready[0] if ready else "TCP BRIDGE NEVER READY")
    counters = re.findall(r"TCP BRIDGE COUNTERS.*", log)
    if counters:
        print(counters[-1])
    # Prove, not assume, that the ABSD engine carried every connection: its
    # passive opens cover every connection sshd logged, and bytes moved
    # through it in both directions.
    sshd_log = (work / "sshd.log").read_text(errors="replace") if (work / "sshd.log").exists() else ""
    sshd_connections = len(re.findall(r"sshd: conn \d+: from ", sshd_log))
    carried = None
    if counters:
        last = counters[-1]
        accepted = int(re.search(r"server=TcpCounters \{[^}]*accepted: (\d+)", last).group(1))
        up = int(re.search(r"to_server_engine=(\d+)", last).group(1))
        down = int(re.search(r"from_sshd=(\d+)", last).group(1))
        carried = (len(ready) == 1 and " server=absd-netstack client=absd " in ready[0]
                   and accepted >= sshd_connections > 0 and up > 0 and down > 0)
        print(f"NETSTACK SSH CARRIED server_engine=absd-netstack accepted={accepted} "
              f"sshd_connections={sshd_connections} to_server_engine={up} from_sshd={down} "
              f"{'OK' if carried else 'FAILED'}")
    if not carried:
        ok = False
    if ok:
        print(f"SSH MATRIX OK target=linux-via-absd-netstack checks={m.checks}")
    elif carried is None:
        print("NETSTACK SSH CARRIED UNPROVEN: no bridge counter line")
    print(f"NETSTACK SSH HOST LOOP {'OK' if ok else 'FAILED'} work={work}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
