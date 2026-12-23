#!/usr/bin/env python3
"""Check tracked documentation or an exported component tree for private literals.

Exit 1 for findings, 2 for an incomplete check, and 0 for a clean scan.
Diagnostics give locations and rule names without printing matching text.
"""
import argparse
from collections import Counter
import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile


def pattern(expression):
    return re.compile(expression, re.IGNORECASE)


RULES = {
    "private-path": pattern(
        r"/(?:home|Users)/[a-z0-9_][\w.+-]*"
        r"|/(?:data/git|gojira/build|mnt/absd)(?=/|\b)"
        r"|\.(?:lanes|campaign-local)/|/tmp/(?:claude|codex|kimi)[-_][\w.-]+"
    ),
    "ipv4": pattern(
        r"(?<![\w.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01])"
        r"|169\.254|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))"
        r"\.\d{1,3}\.\d{1,3}(?!\d|\.\d)"
    ),
    "ipv6": pattern(
        r"(?<![\da-f:])(?:f[cd][\da-f]{2}|fe[89ab][\da-f]):[\da-f:]*:[\da-f:.]*"
        r"|(?<![\da-f:])(?:fc|fd|fe[89ab]):{2}[\da-f:]+"
    ),
    "mac": pattern(
        r"(?<![\da-f:])(?:[\da-f]{2}:){5}[\da-f]{2}(?![\da-f:])"
        r"|(?<![\da-f-])(?:[\da-f]{2}-){5}[\da-f]{2}(?![\da-f-])"
        r"|(?<![\da-f.])(?:[\da-f]{4}\.){2}[\da-f]{4}(?![\da-f.])"
    ),
    "device-serial": pattern(
        r"\b(?:serial(?:[ _-](?:number|no)\.?)?|ahci-(?:disk|write)|nvme-serial|disk-serial)"
        r"\s*[:=]\s*[\"'`]?(?:[a-z0-9]|[\w.-]*\d)[\w.-]*"
    ),
    "ssh-access": pattern(
        r"(?:^|[\s`'\"$])(?:ssh|scp|sftp|rsync)(?=\s)[^\n`]*?"
        r"(?:\s-i\s*[^\s`]+|\bIdentityFile\b|\b[\w.-]+@[\w.-]+"
        r"|\s-o\s*[\"']?(?:User|IdentityFile)\s*[=\s]\s*\S+)"
        r"|\b(?:ssh|sftp)://[\w.-]+@"
        r"|\bIdentityFile\s+\S+|(?:~/|/)\.ssh/(?:id_[\w.-]+|[\w.-]*\.pem)\b"
        r"|(?:^|[\s`'\"$])ssh(?=\s)[^\n`]*?\s-l\s*[\w.-]+"
        r"|\b(?:ssh|scp|sftp)\b[^\n`]*?\s-l\s+[\w.-]+"
    ),
    "credential": pattern(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
        r"|\b(?:gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|"
        r"sk-(?:proj-|ant-)?[a-z0-9_-]{20,}|xox[abprs]-[a-z0-9-]{20,}|"
        r"(?:AKIA|ASIA)[A-Z0-9]{16})\b"
        r"|\b(?:password|passwd|client_secret|api[_-]?key|access[_-]?token|secret[_-]?key)"
        r"\s*[:=]\s*[\"']?[\w+/][\w+/=-]{5,}"
        r"|\b(?:ssh-ed25519|ssh-rsa)\s+AAAA[a-z0-9+/]{30,}={0,3}"
        r"|\bAuthorization:\s*(?:Basic|Bearer)\s+[\w+/=-]{6,}"
        r"|\b[a-z][a-z+.-]*://[^\s:/@]+:[^\s/@]+@"
    ),
    "lan-layout": pattern(
        r"\b(?:private|management|operator'?s?|office|home|development|lab|build)\s+"
        r"(?:LAN|subnet|VLAN)\b"
        r"|\b(?:LAN\s+(?:gateway|subnet)|VLAN(?:\s+ID)?)\s*[:=]\s*\d+"
    ),
}
CONFIG_SUFFIXES = {".cfg", ".conf", ".ini", ".json", ".toml", ".yaml", ".yml", ".env"}
PROSE_SUFFIXES = {
    ".md", ".markdown", ".mdown", ".mdx", ".rst", ".adoc", ".asciidoc", ".org", ".pod", ".texinfo",
}
ROOT_TEXT_SUFFIXES = {".txt", ".text", ".html", ".htm", ".rtf"}


def document(name):
    path = PurePosixPath(name.lower())
    if not path.parts:
        return False
    if {"doc", "docs", "man"}.intersection(path.parts[:-1]) or any(
        re.fullmatch(r"man[1-9][a-z]*", part) for part in path.parts[:-1]
    ):
        return True
    if (path.name.startswith("readme") or path.suffix in PROSE_SUFFIXES
            or (len(path.parts) == 1 and path.suffix in ROOT_TEXT_SUFFIXES)):
        return True
    if (re.search(r"release[-_. ]?notes|changelog", path.name)
            or path.parts[:2] == ("release", "notes")):
        return True
    config = path.suffix in CONFIG_SUFFIXES or bool(
        CONFIG_SUFFIXES.intersection(path.suffixes)
    )
    return (path.parts[:2] == ("operator", "etc")
            or (config and ("example" in name.lower() or "sample" in name.lower()))
            or path.suffix in {".conf", ".cfg", ".ini", ".env"}
            or (config and len(path.parts) == 1))


def paths(root, exported):
    if exported:
        for directory, dirs, files in os.walk(root, onerror=fail):
            dirs[:] = sorted(d for d in dirs if d != ".git")
            for name in sorted(files):
                yield (Path(directory) / name).relative_to(root).as_posix()
            for name in dirs:
                path = Path(directory) / name
                if path.is_symlink():
                    yield path.relative_to(root).as_posix()
    else:
        result = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
        yield from (os.fsdecode(name) for name in result.split(b"\0") if name)


def fail(error):
    raise error


def read_document(path):
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError(f"{path.name}: symbolic link in document path")
    content = path.read_bytes()
    if path.suffix.lower() == ".gz":
        content = gzip.decompress(content)
    # Preserve malformed bytes so a nearby ASCII match remains detectable.
    return content.decode("utf-8", errors="surrogateescape")


def load_allowlist(file):
    entries = {}
    for number, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if (len(fields) != 5 or not document(fields[0]) or fields[1] not in RULES
                or not re.fullmatch(r"[0-9a-f]{64}", fields[2])
                or not re.fullmatch(r"[1-9][0-9]{0,5}", fields[3]) or not fields[4].strip()):
            raise ValueError(f"{file.name}:{number}: invalid allowlist row")
        key = tuple(fields[:3])
        if key in entries:
            raise ValueError(f"{file.name}:{number}: duplicate allowlist row")
        entries[key] = (int(fields[3]), number)
    return entries


def scan(root, exported, allowlist):
    count = findings = 0
    used = Counter()
    for name in sorted(set(paths(root, exported))):
        if not document(name):
            continue
        count += 1
        for number, line in enumerate(read_document(root / name).split("\n"), 1):
            line = line.removesuffix("\r")
            for rule, regex in RULES.items():
                if not regex.search(line):
                    continue
                digest = hashlib.sha256(line.encode("utf-8", errors="surrogateescape")).hexdigest()
                key = (name, rule, digest)
                if key in allowlist and used[key] < allowlist[key][0]:
                    used[key] += 1
                else:
                    print(f"{name}:{number}: {rule}")
                    findings += 1
    if not count:
        raise ValueError("no documentation inputs found")
    for key, (expected, row) in allowlist.items():
        if used[key] != expected:
            print(f"allowlist:{row}: expected {expected} matches, used {used[key]}", file=sys.stderr)
            findings += 1
    print(f"Scanned {count} files, {findings} findings, {sum(used.values())} exceptions.")
    return 1 if findings else 0


def self_test():
    """Exercise the real CLI using a disposable checkout and plain export."""
    def require(condition, message):
        if not condition:
            raise AssertionError(message)

    script = Path(__file__).resolve()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        tool = root / "scripts/check-public-docs.py"
        tool.parent.mkdir()
        shutil.copyfile(script, tool)
        allowlist = tool.with_name("public-docs.allowlist")
        allowlist.write_text("")
        subprocess.run(["git", "init", "-q", str(root)], check=True)

        def run(status, *args):
            result = subprocess.run(
                [sys.executable, "-I", str(tool), *args], capture_output=True, text=True
            )
            require(result.returncode == status,
                    f"expected {status}, got {result.returncode}: {result.stderr}{result.stdout}")
            return result.stdout

        clean = root / "README.md"
        clean.write_text("Connect to testhost.example. Inspect the example with `ssh-keygen -lf key.pub`.\n")
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        run(0)

        private_ip = ".".join(("192", "168", "227", "14"))
        private_ip2 = ".".join(("192", "168", "227", "15"))
        planted = {
            "docs/deep/proof.txt": (private_ip, "ipv4"),
            "docs/deep/proof.log": ("peer fd12:abcd::9", "ipv6"),
            "docs/short.md": ("/".join(("", "home", "x", "build")), "private-path"),
            "docs/guest-prefix.md": ("/".join(("", "home", "operator+lab", "build")), "private-path"),
            "docs/guest-name.md": ("/".join(("", "home", "operator", "build")), "private-path"),
            "sub/README.design": ("/".join(("", "home", "tester", "build", "output")), "private-path"),
            "man/man5/test.5": ("ahci-write=TEST123456", "device-serial"),
            "docs/serial.md": ("Serial number: LETTERSONLY", "device-serial"),
            "docs/serial-underscore.md": ("Serial: _ABC123", "device-serial"),
            "docs/serial-hyphen.md": ("Serial: -ABC123", "device-serial"),
            "docs/serial-period.md": ("Serial: .ABC123", "device-serial"),
            "docs/serial-unicode-digit.md": ("Serial: ١ABC", "device-serial"),
            "release/notes/release-notes.tmpl": ("/tmp/" + "claude-test", "private-path"),
            "examples/test.conf": ("# link 24:8a:07:aa:40:fc", "mac"),
            "examples/sub/test.conf.sample": ("# VLAN ID: 727", "lan-layout"),
            "operator/etc/ssh.conf": ("# ssh -i lab-id tester@host.example", "ssh-access"),
            "docs/ssh-option.md": ("ssh -oUser=exampleuser target.example", "ssh-access"),
            "docs/ssh-identity.md": ("ssh -i lab-id target.example", "ssh-access"),
            "docs/ssh-login.md": ("(ssh HOST -l USER)", "ssh-access"),
            "docs/scp-login.md": ("(scp HOST -l USER)", "ssh-access"),
            "docs/sftp-login.md": ("(sftp HOST -l USER)", "ssh-access"),
            "docs/setup.md": (" ".join(("-----BEGIN", "OPENSSH", "PRIVATE", "KEY-----")), "credential"),
        }
        for name, (line, _) in planted.items():
            file = root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(line + "\n")
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        report = run(1)
        for name, (line, rule) in planted.items():
            require(f"{name}:1: {rule}" in report, f"missed {name}:1")
            require(line not in report, f"printed planted text for {name}")

        name = "docs/deep/proof.txt"
        line, rule = planted[name]
        digest = hashlib.sha256(line.encode()).hexdigest()
        allowlist.write_text(f"{name}\t{rule}\t{digest}\t1\tSynthetic fixture\n")
        require(f"{name}:1: {rule}" not in run(1), "exception missed")
        (root / name).write_text(line + "\n" + private_ip2 + "\n")
        require(f"{name}:2: {rule}" in run(1), "exception hid another hit")
        (root / name).write_text(line + "\n" + line + "\n")
        require(f"{name}:2: {rule}" in run(1), "exception hid another hit")
        (root / name).unlink()
        run(2)

        exported = root / "preview"
        exported.mkdir()
        shutil.copyfile(clean, exported / clean.name)
        allowlist.write_text("")
        run(0, "--tree", str(exported))
        for name in ("guides/install.md", "doc/runbook", "Guide.rst"):
            file = exported / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(private_ip + "\n")
            report = run(1, "--tree", str(exported))
            require(f"{name}:1: ipv4" in report, f"missed exported {name}:1")
            file.unlink()
        loop = root / "loop"
        loop.symlink_to(loop.name)
        run(2, "--tree", str(loop))
        allowlist.write_text(f"\tipv4\t{digest}\t1\tSynthetic fixture\n")
        run(2, "--tree", str(exported))
    print("Public documentation self-test passed.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--tree", help="scan a complete exported component instead of this checkout")
    mode.add_argument("--self-test", action="store_true", help="run planted checks in a checkout and export")
    mode.add_argument("--check-all", action="store_true",
                      help="scan the public export selected for the host gate")
    args = parser.parse_args()
    try:
        if args.self_test:
            return self_test()
        script = Path(__file__).resolve(strict=True)
        checkout = script.parent.parent
        tree = args.tree
        if args.check_all:
            tree = os.environ.get("ABSD_PUBLIC_DOCS_TREE")
            if tree is None:
                if (checkout / ".git").exists():
                    return self_test()
                tree = str(checkout)
        if tree == "":
            raise ValueError("the component tree path is empty")
        exported = tree is not None
        root = Path(tree).resolve(strict=True) if exported else checkout
        if not root.is_dir():
            raise ValueError("the component tree is unavailable")
        return scan(root, exported, load_allowlist(script.with_name("public-docs.allowlist")))
    except (OSError, ValueError, RuntimeError, EOFError, subprocess.CalledProcessError) as error:
        print(f"check-public-docs: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
