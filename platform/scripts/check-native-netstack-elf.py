#!/usr/bin/env python3
"""Artifact and provenance gate for an sshd ELF's network engine
(absd-coord #156 N4).

Trust model. This is an accident guard, not an integrity proof. It stops
a native-engine sshd that did not come out of the guarded build path
(build-native-netstack-sshd.sh) from being booted as if it had: a direct
`cargo build --features smoltcp` with the default features on, an
ELF left over from another head, a deck that copies the wrong file. It is
non-adversarial: whoever can write a provenance record can also replace
the ELF, so nothing here resists someone who means to get past it, and no
signature or protected key is used or claimed.

build-native-netstack-sshd.sh refuses to build unless the resolved
dependency tree of its exact build has absd-netstack and no smoltcp. Two
checks carry that guard to the artifact a consumer boots:

  content     native: no "smoltcp" byte string anywhere (crate symbols are
              v0-mangled `7smoltcp`, panic locations name the registry
              path), at least one `absd_netstack` symbol and the boot line
              "SSH NET ENGINE absd-netstack". Historical "default" comparator:
              smoltcp present, no
              `absd_netstack`, no engine line.
  provenance  native only: ELF.provenance beside the ELF (or --provenance
              FILE) names this ELF's sha256 and the guarded tree
              (smoltcp=0 absd-netstack=1). The content check alone cannot
              tell the guarded build from the two-engine one: the linker
              drops the unused smoltcp code, so the two-engine ELF also has
              no smoltcp bytes (n4-r2 control) and is functionally a
              native-only binary; what differs is the build path.

The writer takes a platform root, not an ELF: it re-derives what it
records. The ABSD worker is built in ROOT/served (the SSH server is its
`ssh` frontend feature; ROOT/ssh's own `sshd` binary is the Linux
reference and does not run on ABSD). From ROOT/served's Cargo outputs it
finds the worker ELF Cargo last uplifted, the build unit that produced
those bytes (deps/absd_served-H, same bytes) and that unit's resolved
feature set (.fingerprint/absd-served-H);
it refuses unless that set is exactly the guarded one and the ABSD-target
`cargo tree` of exactly that set has smoltcp=0 and absd-netstack=1. Only
then does it copy the ELF to ROOT/sshd-netstack.elf and write the record.
So invoking the writer after a two-engine build refuses (self-test, with
a mutant that removes the re-check; and the real control in the lane's
n4-r3 controls). Both SSH build scripts use this writer.

  check-native-netstack-elf.py [--role native|default] [--content-only]
                               [--provenance FILE] ELF...
  check-native-netstack-elf.py --boot ELF...    (generic sshd consumers)
  check-native-netstack-elf.py --write-provenance ROOT  (the build script)
  check-native-netstack-elf.py --self-test

--boot is for consumers that boot whatever sshd they are given
(ssh-matrix.py's ABSD target, contain-matrix.py): an ELF carrying the
ABSD engine is held to the native check with provenance (ELF.provenance,
else sshd-netstack.elf.provenance in the same directory, for decks that
copy sshd-netstack.elf over sshd.elf); any other ELF passes unjudged.

Exit 0 and one "NETSTACK ELF OK" line per ELF, else 1 naming the defect.
--content-only is a diagnostic: content alone cannot refuse the two-engine
ELF.
"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ENGINE_LINE = b"SSH NET ENGINE absd-netstack"
# build-native-netstack-sshd.sh's features, as Cargo resolves them for the
# absd-served unit (no "default", no "smoltcp").
GUARDED_FEATURES = ["dhcpv4", "native-netstack", "ssh"]
WORKSPACE, PACKAGE, BINARY = "served", "absd-served", "absd-served"
UNIT = BINARY.replace("-", "_")   # Cargo's deps/ file stem
TARGET = "x86_64-unknown-absd"
PROVENANCE = re.compile(r"(?m)^ABSD SSH sshd-netstack PROVENANCE tree smoltcp=0 absd-netstack=1 "
                        r"features=--no-default-features,native-netstack,ssh,dhcpv4 sha256=([0-9a-f]{64})$")


def provenance_line(sha256):
    return ("ABSD SSH sshd-netstack PROVENANCE tree smoltcp=0 absd-netstack=1 "
            f"features=--no-default-features,native-netstack,ssh,dhcpv4 sha256={sha256}")


def census(data):
    return {"elf": data[:4] == b"\x7fELF", "smoltcp": data.count(b"smoltcp"),
            "absd_netstack": data.count(b"absd_netstack"), "engine_line": data.count(ENGINE_LINE)}


def refusal(data, role="native"):
    """None when the bytes are an ELF of the named engine, else why not."""
    c = census(data)
    if not c["elf"]:
        return "not an ELF"
    if role == "native":
        wrong = c["smoltcp"] != 0 or c["absd_netstack"] == 0 or c["engine_line"] == 0
        want = "smoltcp=0 absd_netstack>0 engine_line>0"
    elif role == "default":
        wrong = c["smoltcp"] == 0 or c["absd_netstack"] != 0 or c["engine_line"] != 0
        want = "smoltcp>0 absd_netstack=0 engine_line=0"
    else:
        return f"unknown role {role}"
    if wrong:
        return (f"{role} engine wanted ({want}); found smoltcp={c['smoltcp']} "
                f"absd_netstack={c['absd_netstack']} engine_line={c['engine_line']}")
    return None


def provenance_refusal(data, record):
    """None when `record` (text or None) is the guarded build's record for
    exactly these bytes, else why not."""
    if record is None:
        return "no provenance record (missing guarded build receipt)"
    found = PROVENANCE.findall(record)
    if len(found) != 1:
        return "provenance record malformed or not the guarded tree"
    if found[0] != hashlib.sha256(data).hexdigest():
        return f"provenance record names another ELF (sha256 {found[0]})"
    return None


def check(path, role="native", content_only=False, provenance=None):
    """Raise SystemExit naming the defect, or return the OK line."""
    path = pathlib.Path(path)
    data = path.read_bytes()
    why = refusal(data, role)
    prov = "n/a"
    if not why and role == "native" and not content_only:
        record_path = pathlib.Path(provenance) if provenance else path.with_name(path.name + ".provenance")
        record = record_path.read_text() if record_path.is_file() else None
        why = provenance_refusal(data, record)
        prov = "guarded-tree"
    if why:
        raise SystemExit(f"check-native-netstack-elf: {path}: {why}")
    c = census(data)
    return (f"NETSTACK ELF OK role={role} smoltcp={c['smoltcp']} absd_netstack={c['absd_netstack']} "
            f"engine_line={c['engine_line']} provenance={'content-only' if content_only else prov} "
            f"sha256={hashlib.sha256(data).hexdigest()} {path}")


def boot_check(path):
    """For a consumer that boots any sshd it is given: an ELF carrying the
    ABSD engine must pass the native check with a matching record (beside
    it, else the guarded build's record in the same directory); any other
    ELF is not this gate's to judge. Raise SystemExit or return the line."""
    path = pathlib.Path(path)
    c = census(path.read_bytes())
    if c["absd_netstack"] == 0 and c["engine_line"] == 0:
        return f"NETSTACK ELF OK role=not-native (unjudged) {path}"
    record = path.with_name(path.name + ".provenance")
    if not record.is_file():
        record = path.with_name("sshd-netstack.elf.provenance")
    return check(path, "native", provenance=record)


def cargo_tree(root, features):
    """The resolved ABSD-target normal-edge packages of absd-served built with
    `--no-default-features --features FEATURES`: the query
    build-native-netstack-sshd.sh guards with, as a set of names (None when
    Cargo fails: the caller refuses)."""
    toolchain = os.environ.get("ABSD_RUST_TOOLCHAIN") or \
        os.path.expanduser("~/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu")
    env = {k: v for k, v in os.environ.items()
           if k not in ("CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER")}
    env.update(ABSD_REAL_RUSTC=f"{toolchain}/bin/rustc", ABSD_STAGED_SYSROOT=str(root / ".staged-sysroot"),
               RUSTC=str(root / "scripts" / "rustc-staged.sh"), RUSTC_BOOTSTRAP="1",
               RUST_TARGET_PATH=str(root / "targets"))
    cmd = ["cargo", "+1.95.0", "tree", "--offline", "--locked", "--target", TARGET, "-e", "normal",
           "--no-default-features", *(["--features", ",".join(features)] if features else []),
           "-p", PACKAGE, "--prefix", "none"]
    out = subprocess.run(cmd, cwd=root / WORKSPACE, env=env, capture_output=True, text=True)
    if out.returncode != 0:
        return None
    return {line.split()[0] for line in out.stdout.splitlines() if line.strip()}


def built_artifact(target):
    """(ELF path, the producing unit's resolved features) for the sshd Cargo
    last uplifted under the selected target directory, or a refusal string."""
    release = target / TARGET / "release"
    elf = release / BINARY
    if not elf.is_file():
        return f"no Cargo output {elf}"
    data = elf.read_bytes()
    units = [d for d in sorted((release / "deps").glob(f"{UNIT}-*"))
             if d.suffix != ".d" and d.is_file() and d.read_bytes() == data]
    if len(units) != 1:
        return f"{elf} is not exactly one Cargo build unit's output ({len(units)} match)"
    unit = units[0].name.split("-", 1)[1]
    record = release / ".fingerprint" / f"{PACKAGE}-{unit}" / f"bin-{BINARY}.json"
    try:
        features = json.loads(json.loads(record.read_text())["features"])
    except (OSError, ValueError, KeyError, TypeError):
        return f"no readable Cargo fingerprint {record}"
    return elf, features


def build_refusal(root, features, tree):
    """The writer's re-check: the unit that produced the ELF was built with
    exactly the guarded feature set, and the dependency tree of exactly
    that set has smoltcp=0 absd-netstack=1. None, or why not."""
    if sorted(features) != GUARDED_FEATURES:
        return f"built with features {features}, not the guarded {GUARDED_FEATURES}"
    packages = tree(root, features)
    if packages is None:
        return "cargo tree failed for the built feature set"
    found = (int("smoltcp" in packages), int("absd-netstack" in packages))
    if found != (0, 1):
        return f"dependency tree of the built feature set smoltcp={found[0]} absd-netstack={found[1]} (want 0 and 1)"
    return None


def write_provenance(root, tree=cargo_tree, *, controls=None):
    """Copy the guarded build's ELF to its role-specific output and write its
    record, or raise SystemExit and leave neither (any earlier pair is
    removed first)."""
    root = pathlib.Path(root).resolve()
    if controls is None:
        target = root / WORKSPACE / "target"
        out = root / "sshd-netstack.elf"
    else:
        if controls not in (".contain-build", ".fence-build"):
            raise SystemExit("unknown qualification directory")
        directory = root / controls
        target = directory / "target-ssh"
        if target.resolve() != target:
            raise SystemExit("redirected qualification build")
        out = directory / "sshd-controls.elf"
    record = out.with_name(out.name + ".provenance")
    for stale in (out, record):
        stale.unlink(missing_ok=True)
    found = built_artifact(target)
    why = found if isinstance(found, str) else None
    if not why:
        elf, features = found
        why = build_refusal(root, features, tree) or refusal(elf.read_bytes(), "native")
    if why:
        raise SystemExit(f"check-native-netstack-elf: --write-provenance {root}: {why}")
    shutil.copyfile(elf, out)
    line = provenance_line(hashlib.sha256(out.read_bytes()).hexdigest())
    record.write_text(line + "\n")
    return line


def require(condition, message):
    if not condition:
        raise SystemExit(f"check-native-netstack-elf self-test: {message}")


def self_test():
    head = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    native = head + b"_RNvNtCs1_13absd_netstack6engine\0" + ENGINE_LINE + b"\0"
    default = head + b"_RNvNtCs1_7smoltcp5iface\0/registry/smoltcp-0.12.0/src/x.rs\0"
    both = native + default[len(head):]
    require(refusal(native) is None and refusal(default, "default") is None, "good ELFs accepted")
    cases = {"both engines as native": (both, "native"), "default as native": (default, "native"),
             "native as default": (native, "default"), "both engines as default": (both, "default"),
             "no engine line": (native.replace(ENGINE_LINE, b""), "native"),
             "no netstack symbol": (head + ENGINE_LINE, "native"), "not an ELF": (native[1:], "native")}
    for label, (data, role) in cases.items():
        require(refusal(data, role), f"content: {label} refused")
    good = provenance_line(hashlib.sha256(native).hexdigest()) + "\n"
    require(provenance_refusal(native, good) is None, "a matching record accepted")
    records = {"no record": None, "another ELF": provenance_line("0" * 64),
               "smoltcp in the tree": good.replace("smoltcp=0", "smoltcp=1"),
               "default features": good.replace("--no-default-features,", ""),
               "two records": good + good, "empty": ""}
    for label, record in records.items():
        require(provenance_refusal(native, record), f"provenance: {label} refused")
    # A controls build cannot borrow the stock unit or replace its output.
    with tempfile.TemporaryDirectory() as tmp:
        root = fake_root(pathlib.Path(tmp), native, GUARDED_FEATURES)
        write_provenance(root, fake_tree)
        stock = root / "sshd-netstack.elf"
        directory = root / ".contain-build"
        controls = directory / "sshd-controls.elf"
        directory.mkdir()
        try:
            write_provenance(root, fake_tree, controls=".contain-build")
            require(False, "missing controls unit accepted")
        except SystemExit as exc:
            require("no Cargo output" in str(exc), "missing controls unit")
        other = native + b"controls"
        fake_root(directory, other, GUARDED_FEATURES)
        (directory / WORKSPACE / "target").rename(directory / "target-ssh")
        write_provenance(root, fake_tree, controls=".contain-build")
        require(stock.read_bytes() == native and controls.read_bytes() == other, "separate outputs")
        boot_check(stock)
        boot_check(controls)
        controls.write_bytes(native)
        try:
            boot_check(controls)
        except SystemExit:
            pass
        else:
            require(False, "substituted controls worker accepted")
    writer = writer_cases(native, default)
    killed = writer_mutants(native)
    booted = boot_cases(native, default)
    print(f"NETSTACK ELF CHECK SELF-TEST PASS content_refused={len(cases)} provenance_refused={len(records)} "
          f"writer_refused={writer} writer_mutants_killed={len(killed)} boot_cases={booted}")


COMBINED = ["default", "native-netstack", "smoltcp", "ssh"]   # Cargo's set for `--features smoltcp`


def fake_tree(root, features):
    """Cargo's resolution as the n4-r2 control found it: smoltcp is in the
    tree whenever the default or smoltcp feature is on."""
    return {PACKAGE, "absd-sshd", "absd-net", "absd-netstack"} | \
        ({"smoltcp"} if {"default", "smoltcp"} & set(features) else set())


def fake_root(base, elf, features, unit="0123456789abcdef", uplift=True):
    """ROOT/ssh/target as Cargo leaves it after one sshd build."""
    release = base / WORKSPACE / "target" / TARGET / "release"
    (release / "deps").mkdir(parents=True)
    (release / "deps" / f"{UNIT}-{unit}").write_bytes(elf)
    (release / "deps" / f"{UNIT}-{unit}.d").write_text(f"{UNIT}: src/main.rs\n")
    if uplift:
        (release / BINARY).write_bytes(elf)
    fp = release / ".fingerprint" / f"{PACKAGE}-{unit}"
    fp.mkdir(parents=True)
    (fp / f"bin-{BINARY}.json").write_text(json.dumps({"features": json.dumps(features)}))
    return base


def writer_outcome(module, elf, features, tree=fake_tree, **kw):
    """(refusal or None, gate verdict on ROOT/sshd-netstack.elf) for one
    writer invocation in a fresh fake root."""
    with tempfile.TemporaryDirectory() as tmp:
        root = fake_root(pathlib.Path(tmp), elf, features, **kw)
        try:
            module["write_provenance"](root, tree)
            why = None
        except SystemExit as e:
            why = str(e)
        out = root / "sshd-netstack.elf"
        try:
            gate = check(out) if out.is_file() else "no ELF written"
        except SystemExit as e:
            gate = f"refused: {e}"
        return why, gate


def writer_cases(native, default):
    me = globals()
    why, gate = writer_outcome(me, native, GUARDED_FEATURES)
    require(why is None and gate.startswith("NETSTACK ELF OK"), f"writer: guarded build accepted ({why}; {gate})")
    # The negative test (Kimi n4-r3): the two-engine build's ELF has the
    # native content, and invoking the writer on it must not produce a pass.
    refused = {"two-engine build (Cargo's features)": (native, COMBINED, fake_tree, {}),
               "DHCP omitted": (native, ["native-netstack", "ssh"], fake_tree, {}),
               "smoltcp feature on, defaults off": (native, ["native-netstack", "smoltcp"], fake_tree, {}),
               "guarded features but tree has smoltcp": (native, GUARDED_FEATURES,
                                                         lambda r, f: fake_tree(r, f) | {"smoltcp"}, {}),
               "guarded features but no absd-netstack": (native, GUARDED_FEATURES,
                                                         lambda r, f: fake_tree(r, f) - {"absd-netstack"}, {}),
               "cargo tree fails": (native, GUARDED_FEATURES, lambda r, f: None, {}),
               "no uplifted ELF": (native, GUARDED_FEATURES, fake_tree, {"uplift": False}),
               "default engine bytes": (default, GUARDED_FEATURES, fake_tree, {})}
    for label, (elf, features, tree, kw) in refused.items():
        why, gate = writer_outcome(me, elf, features, tree, **kw)
        require(why and not gate.startswith("NETSTACK ELF OK"), f"writer: {label} refused ({why}; {gate})")
    with tempfile.TemporaryDirectory() as tmp:
        root = fake_root(pathlib.Path(tmp), native, GUARDED_FEATURES)
        # An ELF put where Cargo's output goes by hand is no build unit's.
        (root / WORKSPACE / "target" / TARGET / "release" / BINARY).write_bytes(native + b"\0")
        (root / "sshd-netstack.elf").write_bytes(native)
        (root / "sshd-netstack.elf.provenance").write_text(provenance_line(hashlib.sha256(native).hexdigest()))
        try:
            write_provenance(root, fake_tree)
            require(False, "writer: hand-placed ELF refused")
        except SystemExit:
            pass
        require(not (root / "sshd-netstack.elf").exists() and not (root / "sshd-netstack.elf.provenance").exists(),
                "writer: a refusal leaves no earlier ELF or record behind")
    return len(refused) + 1


# Source mutants of the writer; each must turn the two-engine negative test
# into a pass (the gate accepting the two-engine ELF), or the test is not
# what holds the guarantee.
WRITER_MUTANTS = {
    "re-check removed": [("why = build_refusal(root, features, tree) or refusal(", "why = refusal(")],
    "tree queried for the guarded set, not the built one; no feature check": [
        ("    if sorted(features) != GUARDED_FEATURES:\n        return f\"built with features {features}, "
         "not the guarded {GUARDED_FEATURES}\"\n", ""),
        ("packages = tree(root, features)", "packages = tree(root, GUARDED_FEATURES)")],
}


def writer_mutants(native):
    import inspect
    source = inspect.getsource(write_provenance) + "\n\n" + inspect.getsource(build_refusal)
    killed = []
    for label, edits in WRITER_MUTANTS.items():
        text = source
        for old, new in edits:
            require(text.count(old) == 1, f"writer mutant {label}: anchor not found once")
            text = text.replace(old, new)
        scope = dict(globals())
        exec(compile(text, f"<writer mutant {label}>", "exec"), scope)
        why, gate = writer_outcome(scope, native, COMBINED)
        require(why is None and gate.startswith("NETSTACK ELF OK"),
                f"writer mutant survived (the negative test did not depend on it): {label} ({why}; {gate})")
        killed.append(label)
    return killed


def boot_cases(native, default):
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        (d / "sshd.elf").write_bytes(default)
        require("not-native" in boot_check(d / "sshd.elf"), "boot: a default ELF is not judged")
        # A deck's copy of sshd-netstack.elf over sshd.elf, record beside.
        (d / "sshd.elf").write_bytes(native)
        for label in ("no record", "record for other bytes"):
            if label == "record for other bytes":
                (d / "sshd-netstack.elf.provenance").write_text(provenance_line("0" * 64) + "\n")
            try:
                boot_check(d / "sshd.elf")
                require(False, f"boot: native ELF with {label} refused")
            except SystemExit:
                pass
        (d / "sshd-netstack.elf.provenance").write_text(provenance_line(hashlib.sha256(native).hexdigest()) + "\n")
        require(boot_check(d / "sshd.elf").startswith("NETSTACK ELF OK role=native"), "boot: recorded copy accepted")
    return 4


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) == 3 and argv[0] == "--write-controls":
        return print(write_provenance(argv[1], controls=argv[2]))
    if len(argv) == 2 and argv[0] == "--write-provenance":
        return print(write_provenance(argv[1]))
    if len(argv) >= 2 and argv[0] == "--boot":
        for path in argv[1:]:
            print(boot_check(path))
        return None
    role, content_only, provenance = "native", False, None
    while argv[:1] and argv[0].startswith("--"):
        flag, argv = argv[0], argv[1:]
        if flag == "--content-only":
            content_only = True
        elif flag in ("--role", "--provenance") and argv:
            value, argv = argv[0], argv[1:]
            role, provenance = (value, provenance) if flag == "--role" else (role, value)
        else:
            raise SystemExit(__doc__)
    if not argv:
        raise SystemExit(__doc__)
    for path in argv:
        print(check(path, role, content_only, provenance))


if __name__ == "__main__":
    main(sys.argv[1:])
