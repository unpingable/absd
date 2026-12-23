#!/usr/bin/env python3
"""Assemble the ABSD public source tree from pinned development revisions.

    assemble.py build OUT [--config assembly.toml] [--report DIR]
                          [--require-publishable] [--exam-complete FILE --exam-sha256 HEX]
    assemble.py commit OUT -m MESSAGE [--staging] [--identity "NAME <EMAIL>"]
    assemble.py archive OUT FILE [--prefix DIR/] [--report ASSEMBLY.md]

`build` replaces the contents of OUT (keeping OUT/.git) with the tree the
configuration describes, writes OUT/SOURCE-MANIFEST.toml and
OUT/THIRD-PARTY.md, and writes a report beside it. The report keeps these
questions apart and never folds them into one answer:

    PINS          do the components agree about each other's revisions
    PRIVATE       host names, home paths, addresses, credentials in OUT
    SOURCE        each component's own scripts/provenance.py verdict
    NOTICES       configured linked-input notice check (separate from SOURCE)
    REPRODUCIBLE  does a second assembly give the same tree
    QUALIFICATION what the release itself says was not run on it
    PUBLISHABLE   the configured checks above, a committed assembler, nothing held

PUBLISHABLE means the tree is safe to publish as it describes itself. It is
not a statement that any qualification suite passed: what was not run is
listed under QUALIFICATION, written into the manifest and never counted as
a pass.

PROVENANCE-REPORTS.json beside ASSEMBLY.md keeps the component reporters'
stdout, stderr and exit statuses as development evidence. ASSEMBLY.md
records its SHA-256.

OUT carries NOT-FOR-PUBLICATION.md from the first moment of a build until
the end of one that found the tree publishable. `commit` records only the
tree the last build produced, and a tree that is not publishable only with
--staging and never on `main`. It needs an explicit Git identity (given, or
configured) and reports success only when HEAD holds that tree. `archive`
writes the committed tree as a gzip tar and reports success only when the
file, read back, is that tree. With --report it adds the filename and SHA-256
to the report stamped by build.

A discharge with `exam_complete = "COMPLETE.json"` requires the examiner's
schema_version 1 JSON record and a separately supplied SHA-256. Its
`source_tree` names the assembled Git tree excluding the staging marker and
`manifest_sha256` names SOURCE-MANIFEST.toml. The inputs affect the report
and publication verdict without affecting the examined tree.

Licensing decisions belong to each component's provenance.toml and
scripts/provenance.py; this tool runs them and carries what they record.
It adds no inventory of its own. Standard library only.
"""

import argparse
import fnmatch
import gzip
import hashlib
import importlib.util
import io
import json
import os
import posixpath
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections import Counter
from pathlib import Path
import check_inputs

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # importing a component's tool must not add files to the tree
MARKER = "NOT-FOR-PUBLICATION.md"
STAMP = "ABSD_ASSEMBLY"  # in OUT/.git: the tree the last build produced, and its verdict
SOURCE_REPORT_TIMEOUT = 600  # seconds per component
# Readiness footer from scripts/provenance.py in both components. The
# renderer ends with a newline and the report command prints another.
SOURCE_REPORT_END = ('\n"NO_KNOWN_BLOCKER" means no recorded obligation or mechanical finding blocks that kind of\n'
                     'release. It does not mean the release is authorized or that its licensing has been cleared.\n\n')
GENERATED = ["SOURCE-MANIFEST.toml", "THIRD-PARTY.md", "tools/assemble.py", "tools/check_inputs.py", "tools/assembly.toml", MARKER]

# What must not reach a public tree. The assembling machine is a development
# machine, so its own user, home and host name are patterns without any
# configuration. A private-pattern file (scripts/provenance.py's, optional)
# adds more; the report says whether one was read. `/home/...` alone is not
# a finding: ABSD has a /home. 10.0.2.0/24 is QEMU's user network.
USER = pwd.getpwuid(os.getuid()).pw_name
HOST = socket.gethostname().split(".")[0]
# The coordination tracker's name. The name is public (the published Preview 2
# helper carries it); the tracker is not. It is a finding of its own kind so
# that each place it stays needs an accept row with a reason and a line count.
TRACKER_NAME = "-".join(("absd", "coord"))
DEVELOPMENT_PATH = re.compile(r"/data/git|\.campaign-local|\.lanes/")
GENERIC = [
    ("home-path", re.compile(r"/home/(?!operator/)[a-z][a-z0-9_-]*/\.[a-z]|/Users/[A-Za-z]|" + re.escape(str(Path.home())))),
    ("assembler-user", re.compile(rf"(?<![A-Za-z0-9]){re.escape(USER)}(?![A-Za-z0-9])", re.I)),
    ("assembler-host", re.compile(rf"(?<![A-Za-z0-9]){re.escape(HOST)}(?![A-Za-z0-9])", re.I)),
    ("development-path", DEVELOPMENT_PATH),
    ("private-address", re.compile(
        r"(?<![\d.])(?:192\.168\.\d{1,3}\.\d{1,3}|10\.(?!0\.2\.)\d{1,3}\.\d{1,3}\.\d{1,3}"
        r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])")),
    ("project-board", re.compile(r"github\.com/users/[\w-]+/projects/")),
    ("tracker-name", re.compile(rf"\b{TRACKER_NAME}\b", re.I)),
    # A link into the private tracker, in any form (web, API, raw-content, clone
    # or SSH address, the owner/name#N shorthand, an issue-comment id), is not
    # the name: never waivable.
    ("private-tracker-url", re.compile(rf"(?:github\.com[:/]+(?:repos/)?|githubusercontent\.com/)[\w.-]+/{TRACKER_NAME}(?![A-Za-z0-9_-])|[\w.-]+/{TRACKER_NAME}#[0-9]+|issuecomment-[0-9]+", re.I)),
    ("private-coordination", re.compile(r"\b(?:PVTI_[A-Za-z0-9_-]+|card\s+[0-9]{6,})\b", re.I)),
]


UNWAIVABLE = {"private-coordination", "private-tracker-url"}
PATH_ROOT_KINDS = frozenset(("HARD path-root", "REVIEW path-root"))

# Match literal POSIX path tokens in prose and source. A slash in a relative
# name, URL route, interpolation suffix or closing tag is not a root.
# Compiler search-path options may introduce an attached absolute path.
ABSOLUTE_PATH = re.compile(
    r"(?:(?<![\w./~$\\@%+<\])}-])(?:-[ILBF])?(?!(?<=:)//)|(?<=file://))"
    r"(/+[\w.-]+(?:/+[\w.+@%=-]+)*)")
BINARY_ABSOLUTE_PATH = re.compile(ABSOLUTE_PATH.pattern, re.ASCII)
HOST_PATH = re.compile(
    r"^((?:/gojira|/mnt/absd|/tank/nfs|/(?:var/)?tmp/claude-\d+|/run/user/\d+/cc-socks"
    r")(?=/|$)|/data/absd-)")
HOST_SCRATCH_PREFIXES = tuple(
    f"{directory}/{prefix}"
    for directory in ("/tmp", "/var/tmp")
    for prefix in ("absd-", "codex-", "c3-", "cart-deploy-gate-", "w1-r7-eligibility.")
)
USER_RUNTIME = "/run/user"
TMP_REFERENCE = "/tmp/absd-reference"  # AG and Nightshift replay tree (platform/fixtures/ag-native/README.md).
EXACT_TMP_FIXTURES = frozenset((
    "/tmp/absd-patch-evil.c",  # Guest patch refusal target (platform/scripts/check-userland.py).
    "/tmp/absd-proof-123",  # Fake SNTP peer state directory (platform/scripts/native-sntp-matrix-tests.py).
    "/tmp/absd-proof-123/chronyd.pid",  # Expected pidfile in the same SNTP peer test.
))
SYSTEM_PATHS = frozenset((
    "/bin",  # Essential commands and interpreters.
    "/sbin",  # System administration commands.
    "/usr",  # System programs, libraries, headers and shared data.
    "/lib",  # System libraries and loader paths.
    "/lib64",  # 64-bit system libraries and loader paths.
    "/etc",  # System and service configuration.
    "/dev",  # System device namespace.
    "/proc",  # Process and kernel interfaces.
    "/sys",  # Kernel device and attribute interfaces.
    "/run",  # Volatile service state, excluding the per-user runtime namespace.
    "/var",  # Variable service state, logs and spool.
    "/boot",  # Boot files and loader configuration.
    "/opt",  # Add-on software installations.
))
ABSD_PATHS = frozenset((
    "/absd",  # Reproducible source remap (platform/cports/build/Makefile:25).
    "/ssh",  # SSH enrollment and state (platform/docs/ENROLLMENT.md).
    "/share",  # ABSD FSD release-bound shared resources (platform/fsd/src/release.rs:27).
    "/releases",  # Release and generation presentation (platform/docs/RELEASE.md).
    "/owners",  # Broker-assigned owner storage (kernel/scripts/broker-policy-test.txt).
    "/runtime",  # Launch profiles and runtime images (kernel/docs/USERSPACE.md).
    "/ag",  # AG service storage and blobs (platform/docs/FILESYSTEM.md).
    "/nightshift",  # Nightshift service database and inputs (platform/scripts/nightshift-matrix.py).
    "/nq",  # NQ configuration, admissions and store (platform/scripts/nq-matrix.py).
    "/observe",  # Observe configuration and state (platform/scripts/observe-matrix.py).
    "/pulse",  # Pulse configuration and durable state (platform/scripts/pulse-matrix.py).
    "/cargo/registry",  # Reproducible Cargo source remap (platform/README.md).
))
GUEST_AND_FIXTURE_PATHS = frozenset((
    "/home/operator",  # Default ABSD guest operator home (QUICKSTART.md).
    "/home/alice",  # Alice's home in the FSD routing tests (platform/fsd/src/route_tests.rs).
    "/home/bob",  # Bob's separate home in the same FSD routing tests.
    "/home/op",  # Operator home in FSD wire vectors (platform/fsd/src/wire_golden_tests.rs).
    "/home/dev",  # Fake home in provenance fixtures (platform/scripts/test_provenance.py).
    "/home/absd",  # Compatibility probe account (platform/compat/data/passwd.txt).
    "/srv/absd-reference",  # NQ reference service tree (platform/fixtures/nightshift-pipeline/README-linux.md).
    TMP_REFERENCE,
    "/root/absd-app-replacement",  # App A state in the outer guest (platform/scripts/app-a-vm-runner.py).
    "/root/absd-e-custody",  # App E receipts in the outer guest (platform/scripts/app-a-vm-runner.py).
    "/data/occurrence",  # App A runner argument fixture (platform/scripts/test_app_a_vm_runner.py).
    "/data/tree",  # Imported compatibility probe tree (platform/compat/cases.tsv).
    "/data/file",  # Filesystem open and write fixture (platform/fs/src/tests.rs).
    "/mnt/input",  # Read-only input ISO in the outer guest (platform/docs/APP-A-VM-RUNNER.md).
    "/build-root",  # Public relocation placeholder for qualification workflow and receipt paths.
    "/build/cache.XXXXXX",  # POSIX mkdtemp test template (platform/c/posix/tests/host/test_mkdtemp.c).
    "/path/to",  # Substitution placeholder in operator commands (platform/docs/OPERATOR-RUNBOOK.md).
    "/absolute",  # Absolute path placeholder and tar test member (platform/userland/test_tar.py).
))
PUBLIC_PATHS = SYSTEM_PATHS | ABSD_PATHS | GUEST_AND_FIXTURE_PATHS
# Directory names may stand alone. Their descendants need a narrower prefix.
SHARED_ANCESTORS = frozenset((
    "/home",  # Conventional account-home parent.
    "/data",  # Compatibility probe working directory and generic storage-budget label.
    "/mnt",  # Conventional mount parent.
    "/root",  # Conventional superuser home.
    "/srv",  # Conventional service-data parent.
    "/tmp",  # Conventional temporary directory name.
))


def hard_path_root(path, development_checked):
    # Host accounts can differ across release builds. Only documented
    # guest homes are public roots. Check literal and normalized paths.
    if path.startswith("/home/"):
        account = path.split("/", 3)[2]
        if account not in ("", ".", "..") and "/home/" + account not in PUBLIC_PATHS:
            return "/home/" + account
    if hard := HOST_PATH.match(path):
        return hard[1]
    if not development_checked and (dev := DEVELOPMENT_PATH.search(path + "/")):
        return dev[0].rstrip("/")
    if path.startswith(HOST_SCRATCH_PREFIXES):
        depth = 4 if path.startswith("/var/tmp/") else 3
        scratch = "/".join(path.split("/", depth)[:depth])
        if scratch != TMP_REFERENCE and path not in EXACT_TMP_FIXTURES:
            return scratch
    return None


def review_path_root(path):
    if path == USER_RUNTIME or path.startswith(USER_RUNTIME + "/"):
        return USER_RUNTIME
    if path not in ("", "/..", "/...") and not path.startswith(HOST_SCRATCH_PREFIXES):
        parts = path.split("/")
        prefixes = ["/".join(parts[:depth]) for depth in range(2, len(parts) + 1)]
        if path not in SHARED_ANCESTORS and PUBLIC_PATHS.isdisjoint(prefixes):
            depth = 2 if prefixes[0] in SHARED_ANCESTORS else 1
            return prefixes[depth - 1]
    return None


def path_root_findings(line, *, hard_only=False):
    tokenizer = BINARY_ABSOLUTE_PATH if hard_only else ABSOLUTE_PATH
    for match in tokenizer.finditer(line):
        path = re.sub(r"/+", "/", match[1]) if "//" in match[1] else match[1]
        if path.endswith(".") and not path.endswith(".."):
            path = path[:-1]
        development_checked = DEVELOPMENT_PATH.search(match[1]) is not None
        normalized = posixpath.normpath(path)
        # Check the original spelling as well as the resolved root.
        hard = hard_path_root(path, development_checked)
        if not hard and normalized != path:
            hard = hard_path_root(normalized, development_checked)
        if hard:
            yield "HARD path-root", hard
            continue
        if development_checked or hard_only:
            continue  # GENERIC counts development-path on the original spelling.
        # A traversal into a public tree can still spell an unfamiliar root.
        original_root = review_path_root(path)
        if original_root:
            yield "REVIEW path-root", original_root
        if normalized not in (path, "/") and (root := review_path_root(normalized)):
            if root != original_root:
                yield "REVIEW path-root", root


class Problem(Exception):
    pass


def git(*args, cwd=None, env=None, text=True, check=True, data=None):
    run = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=text, input=data)
    if check and run.returncode:
        raise Problem(f"git {' '.join(args)}: {run.stderr.strip() if text else run.stderr!r}")
    return run.stdout.strip() if text else run.stdout


def matches(path, patterns):
    return any(fnmatch.fnmatchcase(path, p) or (p.endswith("/") and path.startswith(p)) for p in patterns)


def tree_id(directory, without=()):
    """Git tree id of a plain directory, computed in a throwaway repository
    with no user, system or attribute configuration."""
    with tempfile.TemporaryDirectory() as scratch:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_DIR=scratch + "/g", GIT_WORK_TREE=str(directory), GIT_CONFIG_GLOBAL="/dev/null",
                   GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1")
        settings = ["-c", "core.fileMode=true", "-c", "core.autocrlf=false", "-c", "core.symlinks=true",
                    "-c", "core.attributesFile=/dev/null"]
        git("init", "-q", env=env)
        git(*settings, "add", "-A", "-f", ".", env=env, cwd=directory)
        for name in without:
            git(*settings, "rm", "-q", "--cached", "--ignore-unmatch", "--", name, env=env, cwd=directory)
        return git("write-tree", env=env)


def tree_of_commit(repo, commit, keep):
    """Tree id of the commit's files for which keep(name) holds, by way of a
    scratch index: what an archive of them must hash to."""
    entries = [e for e in git("ls-tree", "-r", "-z", commit, cwd=repo).split("\0") if e and keep(e.split("\t", 1)[1])]
    with tempfile.TemporaryDirectory() as scratch:
        env = dict(os.environ, GIT_INDEX_FILE=scratch + "/index")
        git("update-index", "-z", "--index-info", cwd=repo, env=env, data="\0".join(entries) + "\0")
        return git("write-tree", cwd=repo, env=env), len(entries)


def extract(component, out, pinned):
    """One component: the pinned commit's files, less what is left out, under
    dest. A component with `files_from` is exactly the files another
    component's list names (a workload the platform reads only in part)."""
    repo, rev, dest = component["repo"], component["commit"], out / component["dest"]
    commit = git("rev-parse", f"{rev}^{{commit}}", cwd=repo)
    if commit != rev:
        raise Problem(f"{component['name']}: commit must be a full id, {rev} resolves to {commit}")
    exclude, keep, listed = component.get("exclude", []), list(component.get("keep", [])), None
    if "files_from" in component:
        if exclude or keep:
            raise Problem(f"{component['name']}: a listed component takes no exclusions")
        listed = set(pinned(component["files_from"]).splitlines())
        wanted = lambda name: name in listed
    else:
        wanted = lambda name: not (matches(name, exclude) and not matches(name, keep))
    data = git("archive", "--format=tar", commit, cwd=repo, text=False)
    dropped, members = [], []
    dest.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        all_members = {m.name: m for m in tar if not m.isdir() and m.name != "pax_global_header"}
        if component.get("keep_check_inputs"):
            if listed is not None:
                raise Problem("check-input restoration requires a filtered component")
            # Compute the closure before extracting: only tracked source input
            # bytes from the pinned archive can restore an excluded file.
            while True:
                sources = {n: tar.extractfile(m).read() for n, m in all_members.items()
                           if wanted(n) and n.endswith((".py", ".rs", ".tsv")) and m.isfile()}
                required = {p for p, _, _ in check_inputs.discover(sources)}
                missing = required - all_members.keys()
                if missing:
                    raise Problem(f"{component['name']}: check inputs absent from pinned source: {sorted(missing)}")
                restored = sorted(p for p in required if not wanted(p))
                if not restored:
                    break
                keep.extend(restored)
        # TarFile iteration is cached, so this still covers every member.
        for member in tar:
            if member.isdir() or member.name == "pax_global_header":
                continue
            (members if wanted(member.name) else dropped).append(member)
        # Git can store relative symlinks. Require the filtered archive to
        # keep every extracted file and link target within this component.
        tar.extractall(dest, members=members, filter="data")
    expected, count = tree_of_commit(repo, commit, wanted)
    record = {
        "name": component["name"], "role": component["role"], "source": component["source"],
        "commit": commit, "commit_date": git("show", "-s", "--format=%cI", commit, cwd=repo),
        "source_tree": git("rev-parse", f"{commit}^{{tree}}", cwd=repo),
        "path": component["dest"], "tree": tree_id(dest), "files": len(members),
        "excluded_files": len(dropped), "exclude": exclude, "keep": keep,
        "files_from": component.get("files_from", ""), "license": component.get("license", ""),
        "note": component.get("note", ""),
    }
    # What was written must be the commit's own files and nothing else,
    # whatever an archive attribute or the extraction might have done.
    if record["tree"] != expected or count != len(members):
        raise Problem(f"{component['name']}: wrote tree {record['tree']} ({len(members)} files); the commit's "
                      f"files less the exclusions are {expected} ({count} files)")
    if listed is not None:
        want = pinned(component["tree_from"]).strip()
        if record["tree"] != want or len(members) != len(listed):
            raise Problem(f"{component['name']}: listed files give tree {record['tree']}, "
                          f"{component['tree_from']} pins {want}")
    return record, [m.name for m in dropped]


def pin_checks(config, out):
    """Each `[[pin]]`: a file in the assembled tree must name a component's commit."""
    rows, by_name = [], {c["name"]: c for c in config["component"]}
    for pin in config.get("pin", []):
        commit = by_name[pin["component"]]["commit"]
        found = re.search(pin["pattern"], (out / pin["file"]).read_text())
        named = found.group(1) if found else None
        rows.append(("ok" if named == commit else "DIFFERS", pin["component"], pin["file"], named, commit))
    return rows


def source_edits(config, component, dest):
    """Apply reviewed public-source edits, with complete input/output hashes.

    Line hashes avoid carrying the removed private text into the public
    assembly instructions. No fuzzy matching, implicit redaction or patch
    fallback: a changed source, line or result refuses the assembly.
    """
    records = []
    seen = set()
    for edit in config.get("source_edit", []):
        if edit["component"] != component:
            continue
        rel = Path(edit["path"])
        if rel.is_absolute() or ".." in rel.parts or str(rel) in seen:
            raise Problem(f"invalid or duplicate source edit: {component}:{rel}")
        seen.add(str(rel))
        path = dest / rel
        if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(dest.resolve()):
            raise Problem(f"source edit is not a regular component file: {component}:{rel}")
        original = path.read_bytes()
        if hashlib.sha256(original).hexdigest() != edit["input_sha256"]:
            raise Problem(f"source edit input differs: {component}:{rel}")
        # Conformance vectors contain binary DWARF. Keep both complete
        # blob checks, file mode and original location for both consumers.
        if "fixture_hex" in edit:
            if ("change" in edit or rel.as_posix() != "tests/boot-artifacts-v1/kernel.debug"
                    or not original.startswith(b"\x7fELF")):
                raise Problem(f"invalid debug fixture edit: {component}:{rel}")
            try:
                replacement = bytes.fromhex(edit["fixture_hex"])
            except (TypeError, ValueError) as error:
                raise Problem(f"invalid debug fixture encoding: {component}:{rel}") from error
            if not replacement.startswith(b"\x7fELF"):
                raise Problem(f"invalid debug fixture bytes: {component}:{rel}")
            lines, changes = [replacement], ()
        else:
            lines, changes = original.splitlines(keepends=True), edit["change"]
        used = set()
        for change in changes:
            number = change["line"]
            if number in used or not 1 <= number <= len(lines):
                raise Problem(f"invalid or duplicate source line: {component}:{rel}:{number}")
            used.add(number)
            if hashlib.sha256(lines[number - 1]).hexdigest() != change["input_sha256"]:
                raise Problem(f"source edit line differs: {component}:{rel}:{number}")
            lines[number - 1] = change["text"].encode("utf-8")
        result = b"".join(lines)
        if hashlib.sha256(result).hexdigest() != edit["output_sha256"]:
            raise Problem(f"source edit output differs: {component}:{rel}")
        path.write_bytes(result)
        records.append({key: edit[key] for key in ("path", "input_sha256", "output_sha256", "reason")})
    return records


def notice_check(config, out):
    """A declared release-notice check must run, not merely be documented."""
    spec = config.get("notice_check")
    if spec is None:
        return {"ok": True, "configured": False, "detail": "No linked-input notice check declared; no coverage claim."}
    rel = Path(spec["script"])
    if rel.is_absolute() or ".." in rel.parts:
        raise Problem("notice check script must be inside the assembled tree")
    script = out / rel
    if script.is_symlink() or not script.is_file() or not script.resolve().is_relative_to(out.resolve()):
        raise Problem("notice check script is not a regular assembled file")
    base = os.environ.get(spec["base_env"])
    if not base:
        return {"ok": False, "configured": True, "detail": f"{spec['base_env']} must name the exact published base notices archive."}
    run = subprocess.run([sys.executable, "-B", str(script), "check", "--root", str(out), "--base", base],
                         cwd=out, capture_output=True, text=True)
    try:
        result = json.loads(run.stdout)
    except ValueError:
        result = {}
    passed = (run.returncode == 0 and isinstance(result, dict)
              and result.get("schema") == "absd-linked-notices-check/1" and result.get("result") == "PASS")
    return {"ok": passed, "configured": True, "exit_code": run.returncode,
            "detail": run.stdout + run.stderr, "receipt": result}


def tool(path):
    spec = importlib.util.spec_from_file_location("absd_provenance", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def is_public(component):
    """Whether the component's commit is on a branch of a remote whose URL is
    the public source the configuration names (as far as the local clone's
    remote-tracking refs show; nothing is fetched)."""
    source = component["source"].rstrip("/").removesuffix(".git").rsplit("/", 1)[-1]
    for line in git("remote", "-v", cwd=component["repo"]).splitlines():
        name, url = line.split()[:2]
        if url.rstrip("/").removesuffix(".git").rsplit("/", 1)[-1] != source:
            continue
        if git("branch", "-r", "--contains", component["commit"], "--list", f"{name}/*", cwd=component["repo"]):
            return True
    return False


def private_scan(config, out, prov):
    """Generic patterns, path roots, optional private patterns, credential shapes.
    Binary files search bytes for generic and private patterns and HARD roots."""
    extra = prov.private_patterns()
    patterns = GENERIC + [("private-name", re.compile(p.pattern, p.flags | re.I)) for p in (extra or [])]
    by_name = {c["name"]: c for c in config["component"]}
    accepted = []
    for rule in config.get("accept", []):
        kinds = set(rule["kinds"])
        if UNWAIVABLE & kinds:
            raise Problem("private coordination findings cannot be waived")
        if PATH_ROOT_KINDS & kinds and "line_sha256" not in rule:
            raise Problem("a path-root exception must bind the matching line hashes")
        if "public" in rule and not is_public(by_name[rule["public"]]):
            continue  # the claim "already public" does not hold: the rule accepts nothing
        if "line_sha256" in rule and len(rule["kinds"]) != 1:
            raise Problem("hash-bound private exception must name exactly one pattern kind")
        if rule.get("if_present") and "line_sha256" not in rule:
            raise Problem("an optional private exception must bind the matching line hashes")
        accepted.append(dict(rule, used=0, observed={}))
    hits, waived, path_roots = [], [], {}
    for path in sorted(p for p in out.rglob("*") if (p.is_symlink() or p.is_file())
                       and ".git" not in p.relative_to(out).parts):
        rel = str(path.relative_to(out))
        if rel == MARKER:
            continue
        data = os.fsencode(os.readlink(path)) if path.is_symlink() else path.read_bytes()
        binary = prov.is_binary(data)
        if binary:
            lines = data.decode("latin-1").split("\n")
        else:
            text = data.decode("utf-8", "replace")
            lines = text.splitlines()
        matching_lines, root_lines = {}, {}
        for kind, pattern in patterns:
            matching_lines.setdefault(kind, set()).update(
                index for index, line in enumerate(lines) if pattern.search(line))
        for index, line in enumerate(lines):
            for kind, root in path_root_findings(line, hard_only=binary):
                matching_lines.setdefault(kind, set()).add(index)
                root_lines.setdefault(kind, {}).setdefault(root, set()).add(index)
        if binary and prov.KEY_NAMES.search(rel):
            # A filename-only binary match has no text-line identity.
            matching_lines["credential"] = {None}
        elif not binary:
            spans = list(prov.SECRETS.finditer(text))
            offset = 0
            for index, raw_line in enumerate(text.splitlines(keepends=True)):
                end = offset + len(raw_line)
                if any(match.start() < end and match.end() > offset for match in spans):
                    matching_lines.setdefault("credential", set()).add(index)
                offset = end
        for kind, indices in matching_lines.items():
            if not indices:
                continue
            rules = (a for a in accepted if kind in a["kinds"] and matches(rel, a["paths"]))
            unaccepted = indices
            for rule in rules:
                waived_indices = unaccepted
                if "line_sha256" in rule:
                    hashes = {i: hashlib.sha256(lines[i].encode("utf-8")).hexdigest()
                              for i in sorted(index for index in unaccepted if index is not None)}
                    if kind in PATH_ROOT_KINDS:
                        # Categories may share a file. Spend each occurrence once.
                        remaining = Counter(rule["line_sha256"].get(rel, []))
                        waived_indices = set()
                        for index, digest in hashes.items():
                            if remaining[digest] > 0:
                                remaining[digest] -= 1
                                waived_indices.add(index)
                    if waived_indices:
                        rule["observed"][rel] = [digest for i, digest in hashes.items() if i in waived_indices]
                if waived_indices:
                    rule["used"] += len(waived_indices)
                    waived.append((rel, kind, len(waived_indices), rule["reason"]))
                    unaccepted = unaccepted - waived_indices
                if not unaccepted or kind not in PATH_ROOT_KINDS:
                    break
            if unaccepted:
                hits.append((rel, kind, len(unaccepted), ""))
                for root, numbers in root_lines.get(kind, {}).items():
                    if new_lines := numbers & unaccepted:
                        path_roots.setdefault((rel, kind), {})[root] = {i + 1 for i in new_lines}
    # An accepted rule states how many lines it was written for; more is new.
    over = [f"{a['reason']}: {a['used']} lines, accepted for {a['lines']}" for a in accepted if a["used"] > a["lines"]]
    # Optional exact per-path sequences bind matching UTF-8 lines without their
    # terminators. A count alone cannot refuse substitution on an existing line.
    for rule in accepted:
        if "line_sha256" not in rule:
            continue
        observed, expected = rule["observed"], rule["line_sha256"]
        if rule.get("if_present"):
            expected = {path: hashes for path, hashes in expected.items() if path in observed}
        changed = sorted(path for path in observed.keys() | expected.keys()
                         if observed.get(path) != expected.get(path))
        if changed:
            over.append(f"{rule['reason']}: matching line hashes differ: {', '.join(changed)}")
    return hits, waived, over, extra is not None, path_roots


def examination(row, out, source_tree, complete, expected):
    name = row["exam_complete"]
    if complete is None or expected is None:
        return None, f"supply {name} and its SHA-256"
    if name != "COMPLETE.json" or Path(complete).name != name:
        return None, "expected an examination COMPLETE.json record"
    try:
        data = Path(complete).read_bytes()
    except OSError:
        return None, f"{name} is unreadable"
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected:
        return None, f"{name} SHA-256 differs from the supplied digest"
    try:
        record = json.loads(data)
    except ValueError:
        return None, f"{name} is not valid JSON"
    if not isinstance(record, dict) or type(record.get("schema_version")) is not int or record["schema_version"] != 1:
        return None, f"{name} is not a schema_version 1 examination record"
    manifest = hashlib.sha256((out / "SOURCE-MANIFEST.toml").read_bytes()).hexdigest()
    if record.get("source_tree") != source_tree or record.get("manifest_sha256") != manifest:
        return None, f"{name} names a different source tree or manifest"
    return f"{row['reason']} Examination record: {name}, SHA-256 {digest}.", None


def source_verdicts(config, out=None, source_tree=None, exam_complete=None, exam_sha256=None):
    """Each component's own readiness report, run in a clean checkout of its
    pin. An open obligation the configuration lists under `discharged` is
    one the development repository cannot close and the assembled tree
    answers. SOURCE clears only with a complete report and an answer to
    every open source obligation.

    A component's `staged` table names inputs its own build stages from
    another pinned component (`path = "component"`). The report reads them
    there, so the clean checkout gets that component's pinned files at that
    path, as the build's staging step would put them."""
    rows = []
    discharged = {}
    for row in config.get("discharged", []):
        key = row["component"], row["obligation"]
        if key in discharged:
            raise Problem(f"duplicate discharge: {key[0]}:{key[1]}")
        discharged[key] = (examination(row, out, source_tree, exam_complete, exam_sha256)
                           if "exam_complete" in row else (row["reason"], None))
    by_name = {c["name"]: c for c in config["component"]}
    for component in config["component"]:
        if not component.get("readiness"):
            continue
        with tempfile.TemporaryDirectory() as scratch:
            clone = Path(scratch) / "c"
            git("clone", "-q", "--shared", "--no-checkout", component["repo"], str(clone))
            git("checkout", "-q", "--detach", component["commit"], cwd=clone)
            # Preserve the build's distinction between sibling repositories
            # and first-party paths when classifying linked components.
            siblings = set(component.get("staged_siblings", []))
            if siblings - component.get("staged", {}).keys():
                raise Problem("staged sibling must name a pinned component staging path")
            for path, name in component.get("staged", {}).items():
                rel = Path(path)
                if rel.is_absolute() or ".." in rel.parts or ".git" in rel.parts or name not in by_name or os.path.lexists(clone / rel):
                    raise Problem(f"{component['name']}: invalid staged input {path} = {name}")
                # No tracked symlink among the parents may move the staged tree.
                if (clone / rel).resolve() != clone.resolve() / rel:
                    raise Problem(f"{component['name']}: staged input {path} is reached through a link")
                target = clone / rel
                if path in siblings:
                    target = Path(tempfile.mkdtemp(dir=scratch, prefix="sibling-"))
                else:
                    target.mkdir(parents=True)
                commit, repo = by_name[name]["commit"], by_name[name]["repo"]
                data = git("archive", "--format=tar", commit, cwd=repo, text=False)
                with tarfile.open(fileobj=io.BytesIO(data)) as tar:
                    tar.extractall(target, filter="data")
                # An archive attribute (export-ignore, export-subst) can change
                # what was written. The build's own staging re-hashes; so does this.
                staged, pinned = tree_id(target), git("rev-parse", f"{commit}^{{tree}}", cwd=repo)
                if staged != pinned:
                    raise Problem(f"{component['name']}: staged input {path} is tree {staged}, "
                                  f"{name} {commit} is {pinned}")
                if path in siblings:
                    link = clone / rel
                    link.parent.mkdir(parents=True, exist_ok=True)
                    link.symlink_to(os.path.relpath(target, link.parent))
                    if link.resolve() != target:
                        raise Problem(f"staged sibling link differs: {path}")
                if git("status", "--porcelain", cwd=clone):
                    raise Problem(f"{component['name']}: staged input {path} is not ignored by the component")
            # A component may also stage local Cargo workspace links. Only
            # ignored destinations and tracked manifests in this pin qualify.
            for path, source in component.get("staged_links", {}).items():
                dest, src = Path(path), Path(source)
                if any(not p.parts or p.is_absolute() or ".." in p.parts or ".git" in p.parts
                       for p in (dest, src)):
                    raise Problem(f"invalid staged link {path} = {source}")
                link, target = clone / dest, clone / src
                manifest = target / "Cargo.toml"
                if (os.path.lexists(link) or link.parent.resolve() != link.parent
                        or not manifest.is_file() or manifest.resolve() != manifest
                        or not git("--literal-pathspecs", "ls-files", "--", str(manifest.relative_to(clone)), cwd=clone)):
                    raise Problem(f"untracked, redirected or occupied staged link {path} = {source}")
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(os.path.relpath(target, link.parent))
                if link.resolve() != target or git("status", "--porcelain", cwd=clone):
                    raise Problem(f"staged link {path} is unresolved or not ignored by the component")
            try:
                run = subprocess.run([sys.executable, "scripts/provenance.py", "report", "--require", "source"],
                                     cwd=clone, capture_output=True, timeout=SOURCE_REPORT_TIMEOUT)
                status, stdout, stderr = run.returncode, run.stdout, run.stderr
            except subprocess.TimeoutExpired as error:
                status, stdout, stderr = None, error.stdout or b"", error.stderr or b""
        # Keep the capture reversible, including bytes outside UTF-8.
        receipt = dict(component=component["name"], exit_code=status,
                       stdout=stdout.decode("utf-8", "surrogateescape"),
                       stderr=stderr.decode("utf-8", "surrogateescape"))
        output = stdout.decode("utf-8", "backslashreplace")
        verdicts = dict(re.findall(r"^## ([A-Z_]+): ([A-Z_]+)[ \t]*$", output, re.M))
        headings = list(re.finditer(r"^## SOURCE_PUBLICATION\b[^\n]*", output, re.M))
        heading = re.fullmatch(r"## SOURCE_PUBLICATION: (NO_KNOWN_BLOCKER|NOT_READY)[ \t]*",
                               headings[0].group()) if len(headings) == 1 else None
        open_items, answered = [], []
        # The report branch in each component's scripts/provenance.py prints
        # the finished report, then returns 0 for NO_KNOWN_BLOCKER or prints
        # a terminal stderr line and returns 1 for NOT_READY. Problem is 2.
        not_ready = stderr.splitlines(keepends=True)[-1:] == [b"PROVENANCE REPORT source: NOT_READY\n"]
        if status is None:
            open_items.append(("provenance.py report timed out", None))
        elif heading is None:
            open_items.append(("provenance.py report requires one valid SOURCE_PUBLICATION verdict", None))
        elif (status, heading[1], not_ready) not in ((0, "NO_KNOWN_BLOCKER", False), (1, "NOT_READY", True)):
            open_items.append((f"provenance.py report exited {status} without completing the declared verdict", None))
        elif not output.endswith(SOURCE_REPORT_END):
            open_items.append(("provenance.py report is incomplete", None))
        else:
            section = output[headings[0].end():].split("\n## ", 1)[0]
            blocking = re.split(r"^### (?:For counsel|Notes, not blocking)[ \t]*$", section, maxsplit=1, flags=re.M)[0]
            for bullet in re.findall(r"^- (.*)$", blocking, re.M):
                if re.match(r"File-level licensing .*: pass;", bullet):
                    continue
                found = re.match(r"([A-Z][A-Z0-9-]+): ", bullet)
                reason, pending = discharged.get((component["name"], found[1]), (None, None)) if found else (None, None)
                (answered if reason else open_items).append((bullet, reason or pending))
            if heading[1] == "NOT_READY" and not (open_items or answered):
                open_items.append(("provenance.py report says NOT_READY without an open item", None))
        rows.append((component["name"], verdicts, open_items, answered, receipt))
    return rows


def third_party(config, out, records):
    """THIRD-PARTY.md from each component's provenance.toml: what is in this
    tree that is not first-party, under what terms, from where."""
    lines = ["# Third-party material in this source tree", "",
             "Generated from each component's `provenance.toml`, which is the record to",
             "correct. It lists files carried in this tree. Libraries fetched at build time",
             "are listed per image in each component's `provenance/inventory/`.", ""]
    for record in records:
        base = out / record["path"]
        if record["files_from"]:
            texts = sorted(p.name for p in base.iterdir() if re.match(r"(LICEN[CS]E|NOTICE|COPYING|THIRD_PARTY)", p.name))
            lines += [f"## `{record['path']}/`", "",
                      f"{record['files']} files of {record['source']} at `{record['commit'][:12]}`, "
                      f"{record['license']}. Its own files state the terms: {', '.join(texts) or 'none found'}.", ""]
            continue
        inventory = base / "provenance.toml"
        if not inventory.exists():
            continue
        rules = [r for r in tomllib.loads(inventory.read_text()).get("files", [])
                 if r.get("class") not in (None, "first-party")]
        files = [str(p.relative_to(base)) for p in base.rglob("*") if p.is_file()]
        rows = []
        for rule in rules:
            paths = rule["path"] if isinstance(rule["path"], list) else [rule["path"]]
            present = [p for p in paths if any(fnmatch.fnmatchcase(f, p.replace("**", "*")) for f in files)]
            if not present:
                continue
            rows.append("| " + " | ".join([
                "<br>".join(f"`{record['path']}/{p}`" for p in present), rule.get("class", ""),
                str(rule.get("license", "")),
                str(rule.get("upstream-license", "")),
                str(rule.get("upstream", rule.get("origin", ""))).replace("|", "/"),
            ]) + " |")
        if rows:
            lines += [f"## `{record['path']}/`", "",
                      "| Path | Class | Licence | Upstream licence | Upstream |", "|---|---|---|---|---|", *rows, ""]
    (out / "THIRD-PARTY.md").write_text("\n".join(lines))


def manifest(config, records):
    def q(value):
        return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'

    release = config["release"]
    lines = ["# What this source tree was assembled from. Generated; do not edit.",
             "# `tree` is the Git tree id of `path` in this repository:",
             "#     git rev-parse HEAD:<path>",
             "# It is the tree of the named commit's files less those `exclude` names",
             "# (and `keep` restores), or, where `files_from` is given, of exactly the",
             "# files that list names. Explicit source edits, if any, are recorded below;",
             "# filtered_tree is the unchanged subset before those edits.", "",
             "[release]", f"id = {q(release['id'])}", f"date = {q(release['date'])}",
             f"status = {q(release['status'])}", f"assembler = {q(config['_assembler'])}",
             "# Qualification that was NOT run on this release. An empty list would mean",
             "# everything the README names was run; nothing listed here is a pass.",
             "not_run = [" + ", ".join(q(item) for item in config["not_run"]) + "]", ""]
    if config.get("toolchain"):
        lines.append("[toolchain]")
        lines += [f"{key} = {q(value)}" for key, value in config["toolchain"].items()]
        lines.append("")
    if config.get("notice_check"):
        lines += ["# Check configuration, not a success receipt.", "[notice_check]"]
        lines += [f"{key} = {q(value)}" for key, value in config["notice_check"].items()]
        lines.append("")
    for record in records:
        lines.append("[[component]]")
        for key in ("name", "role", "source", "commit", "commit_date", "source_tree", "path", "tree"):
            lines.append(f"{key} = {q(record[key])}")
        lines.append(f"dest = {q(record['path'])}")
        lines.append(f"files = {record['files']}")
        lines.append(f"excluded_files = {record['excluded_files']}")
        if record["license"]:
            lines.append(f"license = {q(record['license'])}")
        if record["files_from"]:
            lines.append(f"files_from = {q(record['files_from'])}")
        else:
            lines.append("exclude = [" + ", ".join(q(p) for p in record["exclude"]) + "]")
            if record["keep"]:
                lines.append("keep = [" + ", ".join(q(p) for p in record["keep"]) + "]")
        if record["note"]:
            lines.append(f"note = {q(record['note'])}")
        if record.get("edits"):
            lines.append(f"filtered_tree = {q(record['filtered_tree'])}")
            for edit in record["edits"]:
                lines.append("[[component.source_edit]]")
                lines += [f"{key} = {q(value)}" for key, value in edit.items()]
        lines.append("")
    return "\n".join(lines)


def assemble(config, out):
    for entry in out.iterdir() if out.exists() else []:
        if entry.name != ".git":
            shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()
    out.mkdir(parents=True, exist_ok=True)
    (out / MARKER).write_text("# Not for publication\n\nAn assembly is in progress or did not finish.\n")
    by_name = {c["name"]: c for c in config["component"]}

    def pinned(spec):
        """`component:path`: that file at the component's pinned commit."""
        name, path = spec.split(":", 1)
        return git("show", f"{by_name[name]['commit']}:{path}", cwd=by_name[name]["repo"]) + "\n"

    records, dropped = [], {}
    unknown = {e["component"] for e in config.get("source_edit", [])} - set(by_name)
    if unknown:
        raise Problem(f"source edits name unknown components: {sorted(unknown)}")
    for component in config["component"]:
        record, gone = extract(component, out, pinned)
        record["filtered_tree"] = record["tree"]
        record["edits"] = source_edits(config, component["name"], out / component["dest"])
        if record["edits"]:
            record["tree"] = tree_id(out / component["dest"])
        records.append(record)
        dropped[component["name"]] = gone
    overlay = HERE / config.get("overlay", "overlay")
    for path in sorted(p for p in overlay.rglob("*") if p.is_file()):
        target = out / path.relative_to(overlay)
        if target.exists() or str(path.relative_to(overlay)) in GENERATED:
            raise Problem(f"overlay file collides with the tree: {target.relative_to(out)}")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
    for name in GENERATED[:-1]:
        if (out / name).exists():
            raise Problem(f"a component or the overlay already has {name}")
    # The tool and its configuration travel with the tree they produced.
    (out / "tools").mkdir(exist_ok=True)
    shutil.copy2(Path(__file__).resolve(), out / "tools/assemble.py")
    shutil.copy2(HERE / "check_inputs.py", out / "tools/check_inputs.py")
    shutil.copy2(config["_config_path"], out / "tools/assembly.toml")
    for name in config.get("source_tools", []):
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]*\.py", name):
            raise Problem(f"invalid source tool name: {name!r}")
        source, target = HERE / name, out / "tools" / name
        if source.is_symlink() or not source.is_file() or os.path.lexists(target):
            raise Problem(f"missing or colliding source tool: {name}")
        shutil.copy2(source, target)
    for path in sorted(overlay.rglob("*.md")):
        for named in re.findall(r"`((?:kernel|platform|examples|tools|docs)/[^`\s*<>]+)`", path.read_text()):
            if not (out / named).exists():
                raise Problem(f"{path.relative_to(overlay)} names {named}, which is not in the tree")
    third_party(config, out, records)
    (out / "SOURCE-MANIFEST.toml").write_text(manifest(config, records))
    try:
        # This pre-commit check uses the same discovery as the public gate.
        for record in records:
            dest = out / record["path"]
            files = {str(p.relative_to(dest)): p.read_bytes() for p in dest.rglob("*")
                     if p.is_file()}
            check_inputs.check_file_hashes(files)
            for path, consumer, line in check_inputs.discover(files):
                if not (dest / path).is_file() or (dest / path).is_symlink():
                    raise Problem(f"{record['name']}/{consumer}:{line}: missing check input {path}")
    except (check_inputs.Problem, SyntaxError) as error:
        raise Problem(str(error)) from error
    return records, dropped


def assembler_identity():
    """The commit of this repository, or why the assembly is not a function
    of committed inputs."""
    status = git("status", "--porcelain", cwd=HERE)
    commit = git("rev-parse", "HEAD", cwd=HERE)
    return commit if not status else f"{commit} with uncommitted changes"


def build(args):
    config = tomllib.loads(Path(args.config).read_text())
    # Where each component's development repository is on this machine: a
    # local, untracked file, so the configuration itself can be published.
    repos = tomllib.loads(Path(args.repos).read_text())
    for component in config["component"]:
        if component["name"] not in repos:
            raise Problem(f"{args.repos} names no repository for {component['name']}")
        component["repo"] = os.path.expanduser(repos[component["name"]])
    config["_config_path"] = args.config
    config["_assembler"] = assembler_identity()
    out = Path(args.out).resolve()
    if not (out / ".git").exists():
        out.mkdir(parents=True, exist_ok=True)
        git("init", "-q", "-b", "staging", cwd=out)
    stamp = out / ".git" / STAMP
    stamp.unlink(missing_ok=True)
    records, dropped = assemble(config, out)
    first = tree_id(out, without=[MARKER])
    with tempfile.TemporaryDirectory() as scratch:
        assemble(config, Path(scratch) / "again")
        second = tree_id(Path(scratch) / "again", without=[MARKER])

    prov_path = next(out / c["dest"] / "scripts/provenance.py" for c in config["component"] if c.get("readiness"))
    pins = pin_checks(config, out)
    hits, waived, over, had_private, path_roots = private_scan(config, out, tool(prov_path))
    sources = source_verdicts(config, out, first, getattr(args, "exam_complete", None),
                              getattr(args, "exam_sha256", None))
    notices = notice_check(config, out)

    for key in ("held", "not_run"):
        if not isinstance(config.get(key), list):
            raise Problem(f"the configuration must have a top-level `{key}` list (empty when there is nothing)")
    held = list(config["held"])
    if "uncommitted" in config["_assembler"]:
        held.append("the assembler, its configuration or the overlay has uncommitted changes")
    ok = {
        "PINS": all(row[0] == "ok" for row in pins),
        "PRIVATE": not hits and not over,
        "SOURCE": all(not open_items for _, _, open_items, _, _ in sources),
        "NOTICES": notices["ok"],
        "REPRODUCIBLE": first == second,
    }
    publishable = all(ok.values()) and not held

    text = [f"# Assembly report: {config['release']['id']}", "",
            f"Tree {first} (without {MARKER}), assembler {config['_assembler']}. "
            "A mechanical report; it authorizes nothing.", "", "## Components", ""]
    for r in records:
        text.append(f"- {r['path']}/: {r['source']} {r['commit']}, {r['files']} files, {r['excluded_files']} left out"
                    + (f" (listed by {r['files_from']})" if r["files_from"] else "") + f", tree {r['tree']}")
        for edit in r.get("edits", []):
            text.append(f"  - public source edit {edit['path']}: {edit['input_sha256']} -> "
                        f"{edit['output_sha256']}; {edit['reason']}")
    text += ["", f"## PINS: {'CONSISTENT' if ok['PINS'] else 'INCONSISTENT'}", ""]
    text += [f"- {s}: {f} names {n}; {c} is assembled at {want}" for s, c, f, n, want in pins]
    text += ["", f"## PRIVATE: {'NONE_FOUND' if ok['PRIVATE'] else 'FOUND'}", "",
             f"Private-pattern file read: {'yes' if had_private else 'no (generic patterns only)'}."
             f" Unaccepted: {sum(n for _, _, n, _ in hits)} lines in {len({h[0] for h in hits})} files."
             f" Accepted by rule: {sum(n for _, _, n, _ in waived)} lines in {len({h[0] for h in waived})} files.", ""]
    for rel, kind, n, _ in hits:
        label = "HARD development-path" if kind == "development-path" else kind
        text.append(f"- {rel}: {label} x{n}")
        for root, numbers in sorted(path_roots.get((rel, kind), {}).items()):
            text.append(f"  - {root}: lines {', '.join(map(str, sorted(numbers)))}")
    text += [f"- over the accepted count: {line}" for line in over]
    if waived:
        text += ["", "Accepted:", ""]
        reasons = {}
        for rel, kind, n, reason in waived:
            reasons.setdefault(reason, []).append(f"{rel} ({kind} x{n})")
        for reason, where in reasons.items():
            text += [f"- {reason}: " + "; ".join(where)]
    text += ["", f"## SOURCE: {'NO_KNOWN_BLOCKER' if ok['SOURCE'] else 'NOT_READY'}", ""]
    for name, verdicts, open_items, answered, _ in sources:
        text += [f"- {name}: its own report says " + ", ".join(f"{k} {v}" for k, v in verdicts.items())]
        text += [f"  - open: {bullet}" + (f" ({pending})" if pending else "") for bullet, pending in open_items]
        text += [f"  - answered by this assembly ({reason}): {bullet}" for bullet, reason in answered]
    notice_verdict = "PASS" if notices["ok"] else "NOT_CLEAR"
    if not notices["configured"]:
        notice_verdict = "NOT_CONFIGURED"
    text += ["", f"## NOTICES: {notice_verdict}", "", notices["detail"], ""]
    text += ["", f"## REPRODUCIBLE: {'SAME_TREE' if ok['REPRODUCIBLE'] else 'DIFFERS'}", "",
             f"Two assemblies: {first} and {second}. This is the source tree only, not built artifacts.", ""]
    text += [f"## QUALIFICATION: {'NOT_RUN' if config['not_run'] else 'NOTHING_OUTSTANDING'}", "",
             "What the release states was not run on it (in its manifest and README). Not a check, never a pass.", ""]
    text += [f"- not run: {item}" for item in config["not_run"]]
    text += ["", f"## PUBLISHABLE: {'YES' if publishable else 'NO'}", "",
             "Safe to publish as it describes itself; says nothing about qualification.", ""]
    text += [f"- held: {h}" for h in held]
    text += [f"- {name} is not clear" for name, good in ok.items() if not good]
    report = Path(args.report or f"{out}-report")
    report.mkdir(parents=True, exist_ok=True)
    provenance_data = (json.dumps([receipt for _, _, _, _, receipt in sources], indent=2) + "\n").encode("utf-8")
    (report / "PROVENANCE-REPORTS.json").write_bytes(provenance_data)
    text += ["", f"PROVENANCE-REPORTS.json SHA-256 {hashlib.sha256(provenance_data).hexdigest()}"]
    report_data = ("\n".join(text) + "\n").encode("utf-8")
    (report / "ASSEMBLY.md").write_bytes(report_data)
    (report / "NOTICES-CHECK.json").write_text(json.dumps(notices, indent=2, sort_keys=True) + "\n")
    (report / "excluded.txt").write_text(
        "".join(f"{name}\t{path}\n" for name, paths in dropped.items() for path in paths))

    if publishable:
        (out / MARKER).unlink()
    else:
        why = [f"- {name}: not clear" for name, good in ok.items() if not good] + [f"- {h}" for h in held]
        (out / MARKER).write_text(
            "# Not for publication\n\nThis tree is a staging assembly. It must not be published or\n"
            "redistributed: the checks below have not passed.\n\n" + "\n".join(why) + "\n")
    stamp.write_text(f"{first} {'publishable' if publishable else 'staging'}\n"
                     f"{hashlib.sha256(report_data).hexdigest()}\n")
    print("\n".join(line for line in text if line.startswith("## ")))
    print(f"report: {report}/ASSEMBLY.md")
    if args.require_publishable and not publishable:
        return 1
    return 0 if ok["PRIVATE"] and ok["REPRODUCIBLE"] else 2


def commit(args):
    """Record the tree the last build produced, and nothing else."""
    out = Path(args.out).resolve()
    stamp = out / ".git" / STAMP
    if not stamp.exists():
        raise Problem("no completed build of this tree (run build first)")
    tree, verdict = stamp.read_text().splitlines()[0].split()
    if tree_id(out, without=[MARKER]) != tree:
        raise Problem("the tree has changed since the last build")
    branch = git("symbolic-ref", "--short", "HEAD", cwd=out)
    if verdict != "publishable" or (out / MARKER).exists():
        if not args.staging:
            raise Problem(f"this tree is a staging assembly ({MARKER}); use --staging to record it locally")
        if branch == "main":
            raise Problem("a staging assembly is never committed on main")
    elif args.staging:
        raise Problem("this tree is publishable; --staging is for one that is not")
    elif branch != "main":
        raise Problem(f"a release is committed on main, not {branch}")
    else:
        # A repository that ever held a staging assembly holds whatever that
        # assembly contained. A release goes in one that never did.
        other = [r for r in git("for-each-ref", "--format=%(refname)", cwd=out).splitlines()
                 if r != "refs/heads/main" and not r.startswith("refs/tags/absd-")]
        if other:
            raise Problem(f"this repository has refs besides main and release tags ({other[0]}): "
                          "commit a release in a fresh repository")
    # An identity Git would guess from the account and host name is not one
    # anybody chose: take the one given, or one configured, or refuse here.
    identity = ["-c", "user.useConfigOnly=true"]
    if args.identity:
        found = re.fullmatch(r"([^<>\n]+?) <([^<>\s]+@[^<>\s]+)>", args.identity)
        if not found:
            raise Problem("--identity must be 'NAME <EMAIL>'")
        identity += ["-c", f"user.name={found.group(1)}", "-c", f"user.email={found.group(2)}"]
    env = {k: v for k, v in os.environ.items() if not re.fullmatch(r"GIT_(AUTHOR|COMMITTER)_(NAME|EMAIL)", k)}
    if subprocess.run(["git", *identity, "var", "GIT_COMMITTER_IDENT"], cwd=out, env=env, capture_output=True).returncode:
        raise Problem("no Git identity for the commit: pass --identity 'NAME <EMAIL>' or configure user.name and user.email")
    before = git("rev-parse", "-q", "--verify", "HEAD", cwd=out, check=False)
    git("add", "-A", "-f", ".", cwd=out)
    for entry in tomllib.loads((out / "SOURCE-MANIFEST.toml").read_text())["component"]:
        staged = git("write-tree", f"--prefix={entry['path']}/", cwd=out)
        if staged != entry["tree"]:
            raise Problem(f"{entry['path']}/ is tree {staged}, the manifest says {entry['tree']}")
    git(*identity, "commit", "-q", "-m", args.message, cwd=out, env=env)
    # Success is a new commit that holds exactly what is in OUT, not the
    # absence of an error message.
    head = git("rev-parse", "--verify", "HEAD^{commit}", cwd=out)
    if head == before or git("rev-parse", "HEAD^{tree}", cwd=out) != tree_id(out) or git("status", "--porcelain", cwd=out):
        raise Problem("the commit did not record the assembled tree")
    print(git("log", "-1", "--format=%H %s", cwd=out))
    return 0


def archive(args):
    """The committed tree as FILE (gzip tar, no name or time in the gzip
    header). Nothing is reported, and FILE is removed, unless FILE read back
    is the tree the last build produced."""
    out, target = Path(args.out).resolve(), Path(args.file).absolute()
    prefix = args.prefix or ""
    if prefix and (not prefix.endswith("/") or prefix.startswith("/") or ".." in Path(prefix).parts):
        raise Problem("--prefix must be a relative directory name ending in /")
    stamp = out / ".git" / STAMP
    if not stamp.exists():
        raise Problem("no completed build of this tree (run build first)")
    stamp_lines = stamp.read_text().splitlines()
    built, verdict = stamp_lines[0].split()
    if tree_id(out, without=[MARKER]) != built:
        raise Problem("the tree has changed since the last build")
    if os.path.lexists(out / MARKER) != (verdict == "staging"):
        raise Problem("the publication marker differs from the last build verdict")
    if subprocess.run(["git", "rev-parse", "-q", "--verify", "HEAD^{commit}"], cwd=out, capture_output=True).returncode:
        raise Problem("nothing is committed in this tree (run commit first)")
    tree = git("rev-parse", "HEAD^{tree}", cwd=out)
    if tree != tree_id(out) or git("status", "--porcelain", cwd=out):
        raise Problem("HEAD is not the assembled tree (run commit after the last build)")
    if os.path.lexists(target):
        raise Problem(f"{target} exists")
    report = getattr(args, "report", None)
    if report:
        report = Path(report)
        report_data = report.read_bytes()
        if len(stamp_lines) != 2 or hashlib.sha256(report_data).hexdigest() != stamp_lines[1]:
            raise Problem("the archive report differs from the one stamped by build")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", target.name):
            raise Problem("the bound archive needs a simple filename")
    data = git("archive", "--format=tar", f"--prefix={prefix}", "HEAD", cwd=out, text=False)
    try:
        with target.open("xb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as packed:
            packed.write(data)
        with tempfile.TemporaryDirectory() as scratch, tarfile.open(target, "r:gz") as tar:
            members = [m for m in tar if m.name != "pax_global_header"]
            if not any(m.isfile() for m in members):
                raise Problem("the archive is empty")
            tar.extractall(scratch, members=members, filter="data")
            written = tree_id(Path(scratch) / prefix) if (Path(scratch) / prefix).is_dir() else None
            extra = sorted(p.name for p in Path(scratch).iterdir()) if prefix else []
            if written != tree or (prefix and extra != [prefix.split("/")[0]]):
                raise Problem(f"the archive holds tree {written}, the assembled tree is {tree}")
        with target.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if report:
            report.write_bytes(report_data + f"\nArchive SHA256: {digest}  {target.name}\n".encode())
    except tarfile.ReadError:
        # What `git archive` writes when every path is left out: not a tar at all.
        target.unlink(missing_ok=True)
        raise Problem("the archive is empty") from None
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    print(f"{digest}  {target.name}\ntree {tree} commit {git('rev-parse', 'HEAD', cwd=out)}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("build")
    p.add_argument("out")
    p.add_argument("--config", default=str(HERE / "assembly.toml"))
    p.add_argument("--repos", default=str(HERE / "repos.local.toml"))
    p.add_argument("--report")
    p.add_argument("--require-publishable", action="store_true")
    p.add_argument("--exam-complete", type=Path)
    p.add_argument("--exam-sha256")
    p = sub.add_parser("commit")
    p.add_argument("out")
    p.add_argument("-m", "--message", required=True)
    p.add_argument("--staging", action="store_true")
    p.add_argument("--identity")
    p = sub.add_parser("archive")
    p.add_argument("out")
    p.add_argument("file")
    p.add_argument("--prefix")
    p.add_argument("--report", help="bind the archive SHA-256 in the exact ASSEMBLY.md produced by build")
    args = parser.parse_args()
    try:
        return {"build": build, "commit": commit, "archive": archive}[args.command](args)
    except (OSError, Problem) as problem:
        print(f"assemble: {problem}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
