"""Bounded C workflow evidence consumers for the stock P5f transport."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

# "Live" is running, runnable or waiting (claim.CREDITED): a starting or terminating child is not working.
# The bracket shows a live direct child of the shell before Ctrl-C; it binds no role, and no state at
# the interrupt (claim.py).
LIVE = {"running", "runnable", "waiting"}
# The child is identified by kernel-observed fields only. Its declared label (declared_name) is
# untrusted display metadata (owner binding 2026-11-16): it is copied into the record as a
# diagnostic and never read by any predicate, so it cannot say which executable or phase ran.


def unique_json(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate process field")
        result[key] = value
    return result


def positive(value):
    return type(value) is int and value > 0


def process_rows(data):
    rows = [json.loads(line, object_pairs_hook=unique_json) for line in data.splitlines()]
    if not rows or any(type(row.get("v")) is not int or row["v"] != 1
                       or row.get("snapshot") not in ("per-slot", "atomic") or not positive(row.get("pid"))
                       for row in rows):
        raise ValueError("Wrong process snapshot")
    if len({r["snapshot"] for r in rows}) != 1:
        raise ValueError("Mixed process snapshot modes")
    if len({r["pid"] for r in rows}) != len(rows):
        raise ValueError("Duplicate process PID")
    return rows


def live_direct_child(data, shell):
    rows = process_rows(data)
    if not positive(shell) or sum(r["pid"] == shell for r in rows) != 1:
        raise ValueError("Primary shell absent")
    found = [r for r in rows if type(r.get("ppid")) is int and r["ppid"] == shell
             and r.get("image") == "filesystem-image" and r.get("state") in LIVE]
    if len(found) != 1 or not positive(found[0].get("incarnation")):
        raise ValueError("No unique live compiler-child incarnation")
    row = found[0]
    return dict(parent=shell, child=row["pid"], incarnation=row["incarnation"], state=row["state"],
                declared_name=row.get("declared_name"))


def last_claim(data):
    """Diagnostic only: the highest positive incarnation in a snapshot, or None.

    Never raises and never refuses a snapshot: unrelated rows may carry any incarnation value.
    """
    try:
        values = [row.get("incarnation") for row in process_rows(data)]
    except (ValueError, TypeError, UnicodeDecodeError):
        return None
    values = [value for value in values if positive(value)]
    return max(values) if values else None


def scratch_prepublication(data):
    entries = data.decode("ascii").splitlines()
    return bool(entries) and len(entries) == len(set(entries)) and all(
        re.fullmatch(r"[0-9]+\.(?:bc|o)", entry) for entry in entries)


def validate_bracket(before, readback, after, prior):
    times = (before.get("end_ns"), readback.get("begin_ns"), readback.get("end_ns"), after.get("begin_ns"))
    if not all(positive(value) for value in times) or any(left >= right for left, right in zip(times, times[1:])):
        raise ValueError("Readback lacks distinct monotonic brackets")
    observed = readback.get("elf_sha256")
    if not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
               for value in (prior, observed)):
        raise ValueError("Noncanonical executable SHA256")
    if observed != prior:
        raise ValueError("Previously published executable changed")

    identity = ("parent", "child", "incarnation")
    for sample in (before, after):
        if not all(positive(sample.get(key)) for key in identity) or sample["parent"] == sample["child"]:
            raise ValueError("Invalid compiler-child identity")
        state = sample.get("state")
        if sample.get("scratch_prepublication") is not True or not isinstance(state, str) or state not in LIVE:
            raise ValueError("Incomplete live prepublication sample")
    if any(before[key] != after[key] for key in identity):
        raise ValueError("No matched live prepublication bracket")


def host_identity(worker, scan, port):
    fingerprints = re.findall(rb"(?m)^sshd: host key 256 (SHA256:[A-Za-z0-9+/]{43}) \(ED25519\)$", worker)
    keys = re.findall(rb"(?m)^sshd: host key (ssh-ed25519 [A-Za-z0-9+/=]+)$", worker)
    if len(fingerprints) != 1 or len(keys) != 1:
        raise ValueError("Missing or ambiguous fresh console key")
    public = keys[0]
    fields = base64.b64decode(public.split()[1], validate=True)
    if (len(fields) != 51 or not fields.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")):
        raise ValueError("Wrong Ed25519 public blob")
    digest = b"SHA256:" + base64.b64encode(hashlib.sha256(fields).digest()).rstrip(b"=")
    endpoint = f"[127.0.0.1]:{port}".encode()
    if digest != fingerprints[0] or scan.splitlines() != [endpoint + b" " + public]:
        raise ValueError("Keyscan does not match independent console identity")
    return public.decode("ascii"), digest.decode("ascii")


def boot_id(raw):
    values = re.findall(rb"(?m)^\S+ fsd: started: boot ([0-9a-f]{32})(?:, uptime [0-9]+ ms)?$", raw)
    if len(values) != 1:
        raise ValueError("Missing or ambiguous observed boot identity")
    return values[0].decode("ascii")


def ssh(client, key, command, timeout=120):
    return client.run(key, command, extra=("-l", "operator", "-o", "IdentityAgent=none"), timeout=timeout)


def readback(client, key, sftp, remote, local, capture_dir, *, timeout=120):
    # The C workflow uses only dedicated ASCII fixture paths.
    for path in (str(remote), str(local)):
        if not re.fullmatch(r"/[A-Za-z0-9_./-]+", path) or ".." in Path(path).parts:
            raise ValueError("Unsupported fixture file path")
    if local.exists() or local.is_symlink():
        raise ValueError("Readback output already exists")
    args = client.transfer_argv(sftp, key, "-o", "IdentityAgent=none", "-b", "-", "operator@127.0.0.1")
    begin = time.monotonic_ns()
    result = subprocess.run(args, input=f"get {remote} {local}\n".encode(), capture_output=True, timeout=timeout)
    end = time.monotonic_ns()
    for suffix, payload in (("stdout", result.stdout), ("stderr", result.stderr)):
        with (capture_dir / (local.name + "." + suffix)).open("xb") as stream:
            stream.write(payload)
    if result.returncode != 0 or not local.is_file() or local.is_symlink():
        raise ValueError("Exact SFTP readback failed")
    with local.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return dict(begin_ns=begin, end_ns=end, elf_sha256=digest)
