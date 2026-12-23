#!/usr/bin/env python3
"""Source lint for the validated-artifact rule (docs/VALIDATED-ARTIFACTS.md).

A regression tripwire, not a data-flow guarantee. A boot ISO's digest comes
from the bytes that were validated (scripts/validated_artifact.py), never
from a fresh hash of a path. This lint catches the ordinary ways a fresh
file hash comes back into the shipped-media producers (SCOPE). Every file
hash it finds there needs an allowlist entry that names its site and says
why it is not an ISO identity. It looks for:

- a path-hashing helper (`sha256_file`, `sha`, `m.sha`, `media.sha`),
  including under an import alias (`from release import sha256_file as h`);
- `hashlib` (also aliased or from-imported) over `.read_bytes()`, `.read()`,
  `open(...)` or `file_digest`, or over a local of the same function bound
  to such a read (`data = p.read_bytes(); hashlib.sha256(data)`);
- an incremental `hashlib` constructor in a function that opens a file;
- a `sha256sum` command, inline or in a local list passed to a call;
- a call of a transparent function. A transparent function is a
  module-level function that returns a value and has a file hash that does
  not sit inside a comparison. It may live in SCOPE or in any scripts/*.py
  module SCOPE imports, transitively. Calls are resolved to a fixed point
  over same-file calls, import bindings and the module names in ALIASES.
  OPAQUE lists the exceptions. Each must have a reason, name a module-level
  function that exists, and that function must still hash a file.

A hash inside a comparison only checks bytes against a record. It is
counted at its own site, but it does not make its function transparent.

Sites are counted per file and enclosing function (`Class.method` or
`outer.inner`), so a new hash in an allowed function changes its count and
fails. The self-test checks three sets of cases:

- REVERTS reapplies each fix from the R6/R7 reviews;
- EVASIONS reapplies the R8 refactors (split read, aliased import, prebuilt
  argv, helper module outside SCOPE);
- blank and missing OPAQUE entries.

The lint must refuse every one.

What it cannot see, inherently or by choice:

- a count-preserving retarget: an allowed site changed to hash something
  else, with the function's count unchanged. Counts bind additions and
  removals, not the meaning of a site. Review of the changed lines is the
  control.
- data flow beyond one function's locals, through attributes, containers,
  instance methods (`release.verified_copy`) or mutated arguments, and
  modules loaded by path rather than imported;
- a copy made without a hash (`copyfile` instead of
  `validated_artifact.place`). The final readback against an independently
  carried validated digest covers those bytes. A record created from a
  fresh hash would make that readback check consistency only, so such a
  refactor needs review.

  check-validated-digests.py            check the scripts
  check-validated-digests.py --list     print every site found
  check-validated-digests.py --self-test
"""
import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("check-validated-digests: optimized Python is refused")


def _oracle_require(condition, message=None):
    """Keep verdict checks and lazy AssertionError diagnostics under optimization."""
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())

import ast
import collections
import functools
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent

# The shipped-media producers: operator, release (including the selection
# cache), media, installer and maintenance.
SCOPE = ("operator_image.py", "release.py", "release_manifest.py", "media.py", "media_operator.py",
         "native_installer.py", "maintenance-native.py")

HELPERS = {"sha256_file", "sha"}
# How the scoped scripts name one another.
ALIASES = {"oi": "operator_image.py", "operator_image": "operator_image.py", "rel": "release.py",
           "release": "release.py", "rm": "release_manifest.py", "release_manifest": "release_manifest.py",
           "m": "media.py", "media": "media.py", "media_operator": "media_operator.py",
           "native_installer": "native_installer.py"}
HASHLIB = {"sha256", "sha512", "sha1", "md5", "new", "blake2b", "blake2s", "file_digest"}

# Hashing functions whose callers are not charged: each hashes only files it
# selects itself (a host tool, the profile file), never a path a caller
# hands it. Every other hashing function is transparent: a call to it counts
# as a file hash at the caller. (file, function) -> reason.
OPAQUE = {
    ("media.py", "tool"): "hashes the host tool binary it resolves by name",
    ("media.py", "profile_sha"): "hashes the named media profile TOML",
    ("media.py", "rust_toolchain"): "hashes the toolchain binaries the profile names",
    ("release_manifest.py", "main"): "CLI dispatcher: returns an exit status, no digest",
    ("operator_image.py", "public_source_identity"):
        "hashes the committed SOURCE-MANIFEST beside a checkout; returns a source identity, not an artifact digest",
    ("c_kit_source.py", "read_installed"): "verifies installed C-port buffers against their receipt; returns the buffers",
    ("served_kernel.py", "built_fsd_accounted"):
        "hashes an ISO only to look up its build record; returns the recorded profile, not a digest",
}

# (file, function) -> (count, reason). Reasons name the excluded class:
#   helper        the path-hashing helper itself
#   non-ISO       a file that is not a boot ISO (ELF, tree, config, script,
#                 manual, key, receipt, record file)
#   sidecar       an ISO's .kernel.debug/.kernel.json sidecar
#   image         the operator disk IMAGE
#   observation   a comparison against an existing record (reconstruction,
#                 verification, consumers): it assigns no identity
#   readback      the final readback against the validated digest
ALLOW = {
    # -- helpers ----------------------------------------------------------------
    ("release.py", "sha256_file"): (1, "helper: the path-hashing helper itself"),
    ("release_manifest.py", "sha256_file"): (1, "helper: the path-hashing helper itself"),
    ("maintenance-native.py", "sha256_file"): (1, "helper: the path-hashing helper itself"),
    ("media.py", "sha"): (1, "helper: the path-hashing helper itself"),
    # -- operator_image -----------------------------------------------------------
    ("operator_image.py", "verify_historical_base"):
        (1, "observation: historical blank disk against its pinned exemption record"),
    ("operator_image.py", "private_https_fetch_bytes"):
        (2, "observation: private fetch receipt inputs (non-ISO) against their receipt; the fetched bytes read once, compared with the receipt"),
    ("operator_image.py", "system_files"):
        (1, "non-ISO: native-C toolkit inputs and current-kit correspondence via native_c.files"),
    ("operator_image.py", "build"): (1, "non-ISO: native-C toolkit inputs via system_files"),
    ("operator_image.py", "main"): (1, "non-ISO: native-C toolkit inputs via build"),
    # -- release.py ---------------------------------------------------------------
    ("release.py", "cmd_build"): (1, "non-ISO: native-C toolkit inputs via operator_image.system_files"),
    ("release.py", "Release.verified_copy"): (1, "observation: a copy against the release manifest record"),
    ("release.py", "Release.verify_artifact"): (1, "observation: a release file against its manifest record"),
    ("release.py", "backup"): (4, "image/non-ISO: backup disk copy against the target IMAGE, and the backup.toml record file"),
    ("release.py", "batch_stage_image"):
        (4, "image/non-ISO: staged disk IMAGE identity checks and the release-manifest record file"),
    ("release.py", "check_staged_slot"): (1, "observation: a target's slot ISO against the recorded boot digest"),
    ("release.py", "cmd_reconfigure"): (2, "non-ISO: the release-manifest record file"),
    ("release.py", "cmd_restore"):
        (2, "image: compare a same-size restored IMAGE against the backup record; "
            "record the verified grown IMAGE before the clone regeneration boot"),
    ("release.py", "cmd_stage"): (2, "non-ISO: the release-manifest record file; stage (selection-cache records)"),
    ("release.py", "finish_selection"):
        (2, "observation: target's installed ISO and the cached ISO against the selection intent record"),
    ("release.py", "grow_clone"):
        (2, "image: authenticate the backup snapshot against its recorded digest and call write_grown_region"),
    ("release.py", "install"): (3, "non-ISO: the release-manifest record file in the install receipt; install_select_cache record"),
    ("release.py", "install_select_cache"):
        (3, "sidecar/non-ISO: the cache ISO's two kernel sidecars and the boot script; the ISO takes its validated digest"),
    ("release.py", "publish_selection_file"): (1, "observation: published bytes against the expected record before rename"),
    ("release.py", "select_cache"): (1, "observation: cached files against select.toml"),
    ("release.py", "select_release"): (2, "observation: the release-manifest record file against its pin; install_select_cache record"),
    ("release.py", "validate_backup"): (1, "observation: backup IMAGE against its record"),
    ("release.py", "write_grown_region"):
        (3, "image: check the old filesystem metadata digest, then encode the grown metadata and superblock checksums"),
    ("release.py", "write_recovery_file"): (1, "observation: recovery file against the bytes written"),
    ("release.py", "write_selection"):
        (3, "observation: target's current ISO, equal to the old slot copy, recorded as recovery state for the intent; "
            "the new ISO takes the recorded boot digest"),
    # -- release_manifest.py --------------------------------------------------------
    ("release_manifest.py", "artifacts"):
        (3, "observation/non-ISO: validated files checked against their digest; unvalidated files are non-ISO "
            "release files and sidecars; origin matching compares with platform files"),
    ("release_manifest.py", "build_table"): (9, "non-ISO: build inputs (scripts, configs, lock files, targets, Makefile)"),
    ("release_manifest.py", "compare"): (5, "observation: the reconstruction comparison against an existing manifest; iso_contents and kernel_artifacts of the ISO under the reconstruction comparison"),
    ("release_manifest.py", "coordination"): (1, "non-ISO: the components pin file"),
    ("release_manifest.py", "document_configuration"): (5, "non-ISO: HTTPS document app, receipt and their inputs"),
    ("release_manifest.py", "dot_tree_hash"): (1, "non-ISO: manual tree"),
    ("release_manifest.py", "iso_contents"):
        (2, "observation: members extracted into a private directory from a snapshot of the bytes read once "
            "(build) or from the ISO under reconstruction comparison"),
    ("release_manifest.py", "kernel_artifacts"): (2, "sidecar: the .kernel.json correspondence record; kernel_artifacts.verify of the boot ELF against its sidecars"),
    ("release_manifest.py", "platform_cargo"): (1, "non-ISO: toolchain binary"),
    ("release_manifest.py", "platform_rustc"): (1, "non-ISO: toolchain binary"),
    ("release_manifest.py", "tarball_fingerprint"): (2, "non-ISO: rust-src tarball against its pin; tree_fingerprint of the unpacked tarball"),
    ("release_manifest.py", "tree_fingerprint"): (1, "non-ISO: source tree fingerprint"),
    ("release_manifest.py", "verify"): (3, "observation: release files against the manifest; iso_contents and kernel_artifacts compared with the manifest"),
    ("release_manifest.py", "write_receipt"): (1, "non-ISO: the manifest record file"),
    # -- media.py (disk-image media profiles; no boot ISO) --------------------------
    ("media.py", "boot"): (6, "image/non-ISO: disk and sentinel unchanged checks, firmware binary; stage_identity record"),
    ("media.py", "bound_kernel"): (2, "observation: kernel ELF against its build record"),
    ("media.py", "check_pair_files"): (1, "observation: pair inputs against their record"),
    ("media.py", "image"): (8, "image: the raw/compact disk image product and its staged non-ISO inputs; fat_stage pair record"),
    ("media.py", "kernel"): (2, "non-ISO: kernel ELF"),
    ("media.py", "pair_record"): (1, "non-ISO: pair input files"),
    ("media.py", "profile_sha"): (1, "non-ISO: profile TOML"),
    ("media.py", "rust_toolchain"): (1, "non-ISO: toolchain binaries"),
    ("media.py", "stage"): (2, "non-ISO: probe and stage inputs"),
    ("media.py", "stage_identity"): (1, "non-ISO: stage record file"),
    ("media.py", "staged"): (2, "observation: staged inputs against their record"),
    ("media.py", "tool"): (1, "non-ISO: host tool binary"),
    ("media.py", "validate"): (6, "observation: disk image and its contents against the receipt; stage_identity record"),
    # -- media_operator.py ----------------------------------------------------------
    ("media_operator.py", "bound_importer_qemu"): (2, "observation: importer inputs and QEMU against their pins"),
    ("media_operator.py", "bound_operator_launch"): (1, "non-ISO: QEMU binary"),
    ("media_operator.py", "check_iso_grub"): (2, "observation: host GRUB module files and font against the profile"),
    ("media_operator.py", "grub_inventory"): (1, "non-ISO: host GRUB module directories"),
    ("media_operator.py", "operator_binding"):
        (7, "non-ISO, plus the kernel's iso-0 tree members, hashed while this build holds the build-tree lock "
            "(cooperating builders only); operator-validate compares the shipped ISO's extracted members with them; grub_inventory (host GRUB modules); kernel_artifacts.verify of the kernel output's sidecars"),
    ("media_operator.py", "operator_boot"): (8, "observation: OUT IMAGE and ISO against the receipt; boot results; bound_operator_build and bound_operator_launch records"),
    ("media_operator.py", "operator_compare"): (3, "observation: two builds' artifacts compared"),
    ("media_operator.py", "operator_image"):
        (4, "observation: the two deterministic rebuilds compared; the shipped one is then read once and validated; operator_binding (see that entry) and publish_operator_records (validated ISO digest)"),
    ("media_operator.py", "operator_image.make_receipt"): (2, "non-ISO: authorized_keys and /etc inputs"),
    ("media_operator.py", "operator_validate"): (7, "observation: OUT artifacts and extracted ISO members against the receipt; bound_operator_build, grub_inventory and check_iso_grub; kernel_artifacts.verify of the extracted ISO kernel against the sidecars"),
    ("media_operator.py", "publish_operator_records"):
        (2, "image/sidecar/readback: IMAGE and ISO sidecars recorded; the final readback"),
    # -- native_installer.py --------------------------------------------------------
    ("native_installer.py", "bind_artifacts"):
        (2, "non-ISO/observation: payload and ELFs; installer.iso checked against its validated digest"),
    ("native_installer.py", "check_physical_credentials"): (1, "non-ISO: authorized_keys"),
    ("native_installer.py", "iso"): (1, "non-ISO: installer kernel ELF digest as the EFI serial label"),
    ("native_installer.py", "operator_input"): (2, "image/non-ISO: operator IMAGE and its MANIFEST"),
    ("native_installer.py", "publish_records"): (1, "readback: recorded files against their records"),
    # -- maintenance-native.py ------------------------------------------------------
    ("maintenance-native.py", "cmd_iso"): (1, "non-ISO: the RAM source, selected before make"),
    ("maintenance-native.py", "cmd_run"): (3, "image/observation: target disk before and after a run; the ISO the run boots"),
    ("maintenance-native.py", "cmd_target"): (2, "image: target disk images"),
    # -- callers charged for functions that return digests (transparent) -----------
    ("media.py", "fat_stage"): (1, "non-ISO: pair input record for the FAT stage (via pair_record)"),
    ("media_operator.py", "bound_operator_build"): (1, "non-ISO, plus iso-0 tree members via operator_binding (see that entry)"),
    ("native_installer.py", "build"): (6, "installer: operator IMAGE input record, and installer.iso's validated digest returned by iso()/bind_artifacts; install_disk.check_kernel (kernel ELFs against their pins) and build_esp (ESP image, non-ISO)"),
    ("release.py", "clone_identity"): (1, "install_select_cache's record (ISO from its validated digest; sidecars and script by path)"),
    ("release.py", "migrate"): (1, "install_select_cache's record (ISO from its validated digest; sidecars and script by path)"),
    ("release.py", "publish_stage_cache"): (1, "install_select_cache's record (ISO from its validated digest; sidecars and script by path)"),
    ("release.py", "stage"): (2, "publish_stage_cache's selection-cache records (see install_select_cache)"),
    ("release_manifest.py", "build"): (7, "manifest assembly: member records from iso_member_records (one read of the validated ISO), artifacts (validated digests), and non-ISO inputs, toolchain, coordination and manual records"),
    ("release_manifest.py", "grub_table"): (1, "non-ISO: host GRUB tree fingerprint"),
    ("release_manifest.py", "iso_member_records"): (2, "observation: iso_contents and kernel_artifacts on a private snapshot of the bytes read once"),
    ("release_manifest.py", "main"): (4, "CLI dispatcher: build, verify, toolchain-check and compare (see their entries)"),
    ("release_manifest.py", "rust_src_table"): (2, "non-ISO: rust-src tree and tarball fingerprints"),
    ("release_manifest.py", "toolchain_check"): (5, "non-ISO: toolchain records compared with a manifest"),
    ("release_manifest.py", "toolchain_tables"): (4, "non-ISO: toolchain records"),
    ("media_operator.py", "install_validated_rebuild"): (1, "observation: the predecessor ISO read once, compared with MANIFEST's iso line"),
    ("operator_image.py", "public_source_identity"): (1, "non-ISO: the committed SOURCE-MANIFEST (OPAQUE to callers)"),
}


@functools.lru_cache(maxsize=None)
def parsed(source, filename):
    return ast.parse(source, filename)


class Context:
    """What one file's names mean for the lint: imports and, per function,
    locals bound to file reads or to a `sha256sum` command list."""

    def __init__(self, tree, filename, known=frozenset()):
        self.filename = filename
        self.modules = dict(ALIASES)          # local name -> scripts file
        self.functions = {}                   # local name -> (scripts file, function)
        self.helpers = set(HELPERS)           # local names of path-hashing helpers
        self.hashlib_modules = {"hashlib"}    # local names of the hashlib module
        self.hashlib_functions = set()        # local names of hashlib constructors
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    if alias.name == "hashlib":
                        self.hashlib_modules.add(local)
                    elif f"{alias.name}.py" in known:
                        self.modules[local] = f"{alias.name}.py"
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    local = alias.asname or alias.name
                    if node.module == "hashlib" and alias.name in HASHLIB:
                        self.hashlib_functions.add(local)
                    elif f"{node.module}.py" in known:
                        if alias.name in HELPERS:
                            self.helpers.add(local)
                        else:
                            self.functions[local] = (f"{node.module}.py", alias.name)
        self.reads = set()
        self.commands = set()

    def bind_locals(self, function):
        """Names in `function` bound to a file read (`x = p.read_bytes()`,
        `with open(p) as f`) or to a list holding "sha256sum"."""
        self.reads, self.commands = local_bindings(function)


@functools.lru_cache(maxsize=None)
def local_bindings(function):
    """Names in `function` bound to a file read or to a list holding "sha256sum"."""
    reads, commands = set(), set()
    for node in ast.walk(function):
        targets, value = [], None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
            targets, value = [node.target], node.value
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            targets, value = [node.optional_vars], node.context_expr
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if not names or value is None:
            continue
        if any(reads_file(n) for n in ast.walk(value)):
            reads.update(names)
        if any(isinstance(n, ast.Constant) and n.value == "sha256sum" for n in ast.walk(value)):
            commands.update(names)
    return frozenset(reads), frozenset(commands)


@functools.lru_cache(maxsize=None)
def context_for(source, filename, known):
    return Context(parsed(source, filename), filename, known)


def reads_file(node):
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    return ((isinstance(func, ast.Name) and func.id == "open")
            or (isinstance(func, ast.Attribute) and func.attr in ("read_bytes", "read", "open")))


def calls_hash(node, opens, context, hashing=frozenset()):
    """The kind of file hash `node` (an ast.Call) is, or None. `hashing`
    holds (file, function) pairs known to hash a file."""
    func = node.func
    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
    if (isinstance(func, ast.Name) and func.id in context.helpers) or (
            isinstance(func, ast.Attribute) and func.attr in HELPERS):
        return "helper call"
    target = None
    if isinstance(func, ast.Name):
        target = context.functions.get(func.id, (context.filename, func.id))
    elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in context.modules:
        target = (context.modules[func.value.id], func.attr)
    if target in hashing:
        return f"indirect via {target[0]}:{target[1]}"
    constructor = ((isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                    and func.value.id in context.hashlib_modules and name in HASHLIB)
                   or (isinstance(func, ast.Name) and func.id in context.hashlib_functions))
    if constructor:
        if name == "file_digest":
            return "hashlib.file_digest"
        for arg in ast.walk(ast.Module(body=[ast.Expr(a) for a in node.args], type_ignores=[])):
            if reads_file(arg):
                return f"hashlib over {arg.func.id if isinstance(arg.func, ast.Name) else arg.func.attr}()"
            if isinstance(arg, ast.Name) and arg.id in context.reads:
                return f"hashlib over local read {arg.id}"
        if not node.args and opens:
            return "incremental hashlib in a function that opens a file"
    for arg in node.args:
        if isinstance(arg, ast.Constant) and arg.value == "sha256sum":
            return "sha256sum command"
        if isinstance(arg, (ast.List, ast.Tuple)) and any(
                isinstance(e, ast.Constant) and e.value == "sha256sum" for e in arg.elts):
            return "sha256sum command"
        if isinstance(arg, ast.Name) and arg.id in context.commands:
            return f"sha256sum command in {arg.id}"
    return None


def sites(source, filename, hashing=frozenset(), known=frozenset()):
    """[(function, line, kind)] for one file's source."""
    tree = parsed(source, filename)
    context = context_for(source, filename, known)
    found = []

    def visit(node, scope):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inner = f"{scope}.{child.name}" if scope else child.name
                if isinstance(child, ast.ClassDef):
                    visit(child, inner)
                    continue
                opens = any(isinstance(n, ast.Call) and (
                    (isinstance(n.func, ast.Name) and n.func.id == "open")
                    or (isinstance(n.func, ast.Attribute) and n.func.attr in ("open", "read_bytes")))
                    for n in ast.walk(child))
                scan(child, inner, opens)
                visit(child, inner)
            elif not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not scope:
                    scan_top(child)

    def scan(function, scope, opens):
        # Only this function's own statements; nested definitions are
        # visited as their own scope. A site inside a comparison only
        # observes (it checks bytes against a record); any other site can
        # produce a digest.
        context.bind_locals(function)
        stack = [(node, False) for node in function.body]
        while stack:
            node, compared = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)) and node is not function:
                if isinstance(node, ast.Lambda):
                    stack.extend((child, compared) for child in ast.iter_child_nodes(node))
                continue
            if isinstance(node, ast.Call):
                kind = calls_hash(node, opens, context, hashing)
                if kind:
                    found.append((scope, node.lineno, kind + (" (compared)" if compared else "")))
            inner = compared or isinstance(node, ast.Compare)
            stack.extend((child, inner) for child in ast.iter_child_nodes(node))

    def scan_top(node):
        context.reads, context.commands = set(), set()
        for n in ast.walk(node):
            if isinstance(n, ast.Call):
                kind = calls_hash(n, False, context, hashing)
                if kind:
                    found.append(("<module>", n.lineno, kind))

    visit(tree, "")
    return sorted(found, key=lambda s: s[1])


def returning(source, filename):
    """Module-level functions with a `return` of a non-constant value: the
    only way a digest they compute reaches their caller."""
    names = set()
    for node in parsed(source, filename).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            own = [n for n in ast.walk(node) if isinstance(n, ast.Return) and n.value is not None
                   and not isinstance(n.value, ast.Constant)]
            if own:
                names.add(node.name)
    return names


def imported(root, sources):
    """SCOPE and every scripts/*.py module they import, transitively."""
    known = frozenset(p.name for p in root.glob("*.py")) | frozenset(sources)
    pending = list(sources)
    while pending:
        name = pending.pop()
        for node in ast.walk(parsed(sources[name], name)):
            modules = ([alias.name for alias in node.names] if isinstance(node, ast.Import)
                       else [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for module in modules:
                file = f"{module}.py"
                if file in known and file not in sources:
                    sources[file] = (root / file).read_text()
                    pending.append(file)
    return known


def all_sites(root=ROOT, overrides=None):
    """Every site in SCOPE and the modules it imports, with indirect calls
    resolved to a fixed point. Imported modules make functions transparent;
    only SCOPE's sites are counted against the allowlist."""
    sources = {name: (root / name).read_text() for name in SCOPE}
    sources.update(overrides or {})
    known = imported(root, sources)
    returns = {name: returning(source, name) for name, source in sources.items()}
    hashing = frozenset()
    while True:
        found = {name: sites(source, name, hashing, known) for name, source in sources.items()}
        # Module-level functions (not methods or nested definitions) that
        # hash a file, other than the helpers already counted directly.
        # Transparent: module-level functions that return a value and have a
        # site that is not only compared, other than the helpers (counted
        # directly) and OPAQUE.
        grown = frozenset((name, function) for name, entries in found.items()
                          for function, _, kind in entries
                          if "." not in function and function not in HELPERS and (name, function) not in OPAQUE
                          and function in returns[name] and not kind.endswith("(compared)"))
        if grown == hashing:
            return found
        hashing = grown


def inventory(root=ROOT, overrides=None, found=None):
    counts = collections.Counter()
    lines = collections.defaultdict(list)
    found = all_sites(root, overrides) if found is None else found
    for name in SCOPE:
        for function, line, kind in found[name]:
            counts[(name, function)] += 1
            lines[(name, function)].append(f"{line}:{kind}")
    return counts, lines


def check(root=ROOT, allow=None, overrides=None, opaque=None):
    allow = ALLOW if allow is None else allow
    found = all_sites(root, overrides)
    counts, lines = inventory(root, overrides, found)
    problems = []
    for key, count in sorted(counts.items()):
        entry = allow.get(key)
        if entry is None:
            problems.append(f"{key[0]} {key[1]}: unlisted file hash at {', '.join(lines[key])}")
        elif entry[0] != count:
            problems.append(f"{key[0]} {key[1]}: {count} file hashes, allowlist says {entry[0]} "
                            f"({', '.join(lines[key])})")
    for key in sorted(set(allow) - set(counts)):
        problems.append(f"{key[0]} {key[1]}: allowlisted but no longer hashes a file; remove the entry")
    for key, (_, reason) in allow.items():
        if not reason.strip():
            problems.append(f"{key[0]} {key[1]}: allowlist entry has no reason")
    return problems + opaque_problems(root, OPAQUE if opaque is None else opaque, overrides, found)


def opaque_problems(root, opaque, overrides, found):
    """Each OPAQUE entry: a reason, a module-level function that exists,
    and that function still hashes a file."""
    problems = []
    for (name, function), reason in sorted(opaque.items()):
        source = (overrides or {}).get(name) or ((root / name).read_text() if (root / name).is_file() else "")
        defined = {n.name for n in parsed(source, name).body
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))} if source else set()
        if not str(reason).strip():
            problems.append(f"{name} {function}: OPAQUE entry has no reason")
        if function not in defined:
            problems.append(f"{name} {function}: OPAQUE names no module-level function")
        elif not any(f == function for f, _, _ in found.get(name, [])):
            problems.append(f"{name} {function}: OPAQUE but no longer hashes a file; remove the entry")
    return problems


# Each fix of the R6/R7 reviews reverted: the lint must refuse every one.
# (file, fixed text, reverted text)
REVERTS = (
    ("release_manifest.py", "    iso, kernel_record = iso_member_records(release_dir, iso_bytes)\n",
     "    iso, kernel_record = iso_contents(release_dir / ISO), kernel_artifacts(release_dir / ISO)\n"),
    ("release_manifest.py", "            digest = validated[rel]\n", "            digest = sha256_file(release_dir / rel)\n"),
    ("release.py", '"iso": SELECT_ISO, "iso_sha256": iso_sha256,',
     '"iso": SELECT_ISO, "iso_sha256": sha256_file(directory / SELECT_ISO),'),
    ("release.py", '"artifacts": {"iso": release.artifact_digests()[ISO],',
     '"artifacts": {"iso": sha256_file(release.path / ISO),'),
    ("release.py", "    log(f\"RELEASE BUILT id={release_id} dir={out} iso={validated[ISO][:16]}\")",
     "    log(f\"RELEASE BUILT id={release_id} dir={out} iso={sha256_file(out / ISO)[:16]}\")"),
    ("media_operator.py", "    iso_sha = validated\n", "    iso_sha = m.sha(out / ISO)\n"),
    ("media_operator.py", "            validated, nondeterministic = install_validated_rebuild(first, out, profile)",
     "            nondeterministic = m.sha(out / ISO)\n"
     "            validated, _ = install_validated_rebuild(first, out, profile)"),
    ("maintenance-native.py", '    print(f"ISO module: {ram} sha256={ram_sha256}")',
     '    print(f"ISO module: {ram} sha256={sha256_file(ram)}")'),
    ("operator_image.py", '             f"iso {iso_sha256}"]',
     '             f"iso {hashlib.sha256((out / ISO).read_bytes()).hexdigest()}"]'),
    ("native_installer.py", "    artifacts['installer.iso'] = validated_iso\n",
     "    artifacts['installer.iso'] = media.sha(out/'installer.iso')\n"),
    ("native_installer.py", "(f'{digest}  {name}\\n' for name, digest in recorded.items())",
     "(f'{media.sha(out/name)}  {name}\\n' for name in recorded)"),
)


# Ordinary refactors the R8 review used to evade the lint, appended to a
# scoped producer (and, for the helper module, a new file): each must refuse.
# (label, {file: appended source}, kind expected in a finding)
EVASIONS = (
    ("split read then hash", {"release.py": "\ndef _evasion(path):\n    data = path.read_bytes()\n"
                                            "    return hashlib.sha256(data).hexdigest()\n"}, "local read"),
    ("aliased helper import", {"release_manifest.py": "\nfrom release import sha256_file as file_hash\n\n"
                                                      "def _evasion(path):\n    return file_hash(path)\n"},
     "helper call"),
    ("preconstructed argv", {"media_operator.py": "\ndef _evasion(path, run):\n"
                                                  "    command = [\"sha256sum\", str(path)]\n    return run(command)\n"},
     "sha256sum command in command"),
    ("helper module outside SCOPE", {"digest_utils.py": "import hashlib\n\ndef file_hash(path):\n"
                                                        "    return hashlib.sha256(path.read_bytes()).hexdigest()\n",
                                     "release.py": "\nimport digest_utils\n\ndef _evasion(path):\n"
                                                   "    return digest_utils.file_hash(path)\n"},
     "indirect via digest_utils.py:file_hash"),
)


def evasions_refused(root=ROOT):
    refused = 0
    for label, appended, kind in EVASIONS:
        overrides = {name: ((root / name).read_text() if (root / name).is_file() and name != "digest_utils.py" else "")
                     + text for name, text in appended.items()}
        problems = check(root, overrides=overrides)
        _oracle_require(any(kind in p and "_evasion" in p for p in problems),
                        lambda: f"{label}: not refused: {problems}")
        refused += 1
    # OPAQUE entries are checked too: a blank reason and a missing function.
    _oracle_require(any("OPAQUE entry has no reason" in p for p in check(
        root, opaque={**OPAQUE, ("media.py", "tool"): " "})))
    _oracle_require(any("OPAQUE names no module-level function" in p for p in check(
        root, opaque={**OPAQUE, ("media.py", "no_such_function"): "missing"})))
    return refused + 2


def reverts_refused(root=ROOT):
    """How many REVERTS the lint refuses; each must still apply."""
    refused = 0
    for name, fixed, reverted in REVERTS:
        source = (root / name).read_text()
        _oracle_require(source.count(fixed) == 1, lambda: f"{name}: revert anchor not found once: {fixed!r}")
        _oracle_require(check(root, overrides={name: source.replace(fixed, reverted)}), lambda: f"{name}: revert passed: {reverted!r}")
        refused += 1
    return refused


def self_test():
    sample = '''
import hashlib
def sha256_file(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()
def record(out):
    return {"iso": sha256_file(out / "a.iso")}
def stream(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()
def from_bytes(data):
    return hashlib.sha256(data).hexdigest()
def other(m, path):
    return m.sha(path), hashlib.sha256(path.read_bytes()).hexdigest()
def tool(run):
    run(["sha256sum", "x"])
class C:
    def method(self, path):
        return sha256_file(path)
'''
    found = sites(sample, "sample.py")
    got = collections.Counter(function for function, _, _ in found)
    want = {"sha256_file": 1, "record": 1, "stream": 1, "other": 2, "tool": 1, "C.method": 1}
    _oracle_require(dict(got) == want, lambda: got)
    _oracle_require("from_bytes" not in got)
    # The allowlist is enforced: an unlisted site, a changed count, a stale
    # entry and an entry without a reason each fail.
    key = ("release.py", "install_select_cache")
    _oracle_require(not check(ROOT, ALLOW))
    unlisted = {k: v for k, v in ALLOW.items() if k != key}
    _oracle_require(any("unlisted file hash" in p for p in check(ROOT, unlisted)))
    recount = {**ALLOW, key: (ALLOW[key][0] + 1, ALLOW[key][1])}
    _oracle_require(any("allowlist says" in p for p in check(ROOT, recount)))
    stale = {**ALLOW, ("release.py", "no_such_function"): (1, "stale")}
    _oracle_require(any("no longer hashes" in p for p in check(ROOT, stale)))
    reasonless = {**ALLOW, key: (ALLOW[key][0], " ")}
    _oracle_require(any("no reason" in p for p in check(ROOT, reasonless)))
    return len(want) + 5 + reverts_refused() + evasions_refused()


def main(argv):
    if argv == ["--self-test"]:
        print(f"VALIDATED DIGEST LINT SELF-TEST OK controls={self_test()}")
        return 0
    if argv == ["--list"]:
        counts, lines = inventory()
        for key, count in sorted(counts.items()):
            print(f"{key[0]}\t{key[1]}\t{count}\t{' '.join(lines[key])}")
        return 0
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    problems = check()
    for problem in problems:
        print(f"validated-digest lint: {problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"VALIDATED DIGEST LINT OK sites={sum(entry[0] for entry in ALLOW.values())} entries={len(ALLOW)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
