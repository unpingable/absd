#!/usr/bin/env python3
"""Landing-gate freshness check for budgets/served-init-headroom.toml (E24).

Usage: check-init-headroom-identity.py --platform PLATFORM_TREE
           [--kernel KERNEL_TREE] [--image ENTRY.kernel=ELF] [--image ENTRY.init=ELF]

The record holds one entry per FSD mode ([legacy] ABSD_FSD_ACCOUNTED=0,
[accounted] =1). Each entry is judged on its own, and the source-default
profile must have an entry for every mode it builds: the platform's
scripts/served_kernel.py main() (no flags; captured without running make) for
a served image (DURABLE_OPTIONS=served) and for a non-served durable image
(DURABLE_OPTIONS=net fsd) gives the features and, where the platform declares
them, the ABSD_FSD_ACCOUNTED modes; a platform that declares none falls back
to build.rs's own default. CURRENT claims exactly this, for every entry: its
census was measured on the same tracked kernel tree (but for the record
itself), with the source-default features, in the entry's own mode, and its figures
(ram_mib, admitted_used, the three peaks, margin, headroom) and identity are
the ones its cited census gives: the receipt at --evidence-root/evidence
(default evidence) whose sha256 is evidence_sha256, and the two
validated captures and runner identity it names by hash under the receipt's
directory, from which generate-init-headroom.py's own extraction must give
back the receipt byte for byte and the entry's figures. The record is parsed
at least as strictly as build.rs (figures bare integers, other values quoted
strings); any format fault is record-wide: STALE, and no entry is reported
CURRENT. A clean Platform checkout at the original measured revision may
use that original evidence directly. For another revision, the pinned
evidence set must hold a successful build-only replay of the measurement.
Compare the resulting init and kernel ELFs, the census ISO staging inputs,
and the path and content digest for every file in the image import manifest.
The per-job enrollment files must have matching paths and lengths. The build
environment is not judged: a build run with environment overrides may differ
from this profile, and this check cannot see it. It assumes, without checking, the pinned dev-env toolchain
image. It does not claim byte equality of served images (the census image
carries the census feature and a lab interim record), of caller-supplied input
bytes the platform embeds in init (EXTERNAL_INPUT: chosen per image build), of
the toolchain. Image hashes must be
recorded and equal any --image given for that entry (a census rebuild at the
candidate). STALE (exit 1) when one of these comparisons fails for any entry
or a source-default mode has no entry; NOT JUDGED (exit 2)
when a listed variable (even empty) is present in this process's environment.

Best-effort diagnostic, not the guarantee: if this process's environment
carries a known override channel (set at all, even empty), it exits 2 (NOT
JUDGED) naming it, since the source-default features it resolves would not be
the ones that environment builds. The list cannot be complete; run it under a
controlled environment (env -i PATH=/usr/bin:/bin), not under make. Host only;
git.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

RECORD = 'budgets/served-init-headroom.toml'
CENSUS_ONLY = 'e24-init-census'
COMMIT = re.compile(r'[0-9a-f]{40}')
SHA = re.compile(r'[0-9a-f]{64}')
ENROLLMENT_PATHS = {'/ssh/authorized_keys', '/ssh/local-login'}

ENTRIES = {'0': 'legacy', '1': 'accounted'}
# Every key an entry carries, as build.rs requires (no more, no fewer).
KEYS = ('ram_mib', 'admitted_used', 'startup_peak', 'steady_peak', 'life_peak', 'margin', 'headroom', 'evidence',
        'evidence_sha256', 'margin_reason', 'measured_kernel', 'measured_platform', 'measured_features',
        'fsd_accounted', 'identity_sha256', 'census_iso_sha256', 'kernel_elf_sha256', 'init_elf_sha256')
FIGURES = ('ram_mib', 'admitted_used', 'startup_peak', 'steady_peak', 'life_peak', 'margin', 'headroom')
EVIDENCE_ROOT = Path('evidence')


def record(path):
    """(entries by mode, record-wide format faults). At least as strict as
    build.rs: only exact [legacy]/[accounted] headings, once each; every
    other line inside an entry is key = value; no repeated key; exactly the
    known keys; fsd_accounted names the table's mode. Any fault makes the
    whole record unjudgeable entry by entry."""
    entries, faults, mode = {}, [], None
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('['):
            modes = [m for m, n in ENTRIES.items() if f'[{n}]' == line]
            if not modes:
                faults.append(f'line {number}: unknown or malformed entry heading {line!r}')
                mode = None
            elif modes[0] in entries:
                faults.append(f'line {number}: repeated entry {line}')
                mode = None
            else:
                mode = modes[0]
                entries[mode] = {}
            continue
        if mode is None:
            faults.append(f'line {number}: {line!r} outside a [legacy] or [accounted] entry')
            continue
        key, eq, value = line.partition('=')
        key = key.strip()
        if not eq:
            faults.append(f'line {number}: not key = value: {line!r}')
        elif key in entries[mode]:
            faults.append(f'line {number}: [{ENTRIES[mode]}] repeated key {key}')
        else:
            entries[mode][key] = value.strip()
    for mode, values in sorted(entries.items()):
        name = ENTRIES[mode]
        for key in sorted(set(KEYS) - set(values)):
            faults.append(f'[{name}] missing {key}')
        for key in sorted(set(values) - set(KEYS)):
            faults.append(f'[{name}] unknown key {key}')
        # As build.rs: figures are bare unsigned integers (a quoted "65" is not
        # a number), every other value a non-empty quoted string.
        for key in FIGURES:
            if key in values and not re.fullmatch(r'[0-9]+', values[key]):
                faults.append(f'[{name}] {key} is not a number: {values[key]!r}')
        for key in set(KEYS) - set(FIGURES):
            if key in values:
                if re.fullmatch(r'"[^"]+"', values[key]):
                    values[key] = values[key][1:-1]
                else:
                    faults.append(f'[{name}] {key} must be a non-empty quoted string: {values[key]!r}')
        if 'fsd_accounted' in values and values['fsd_accounted'] != mode:
            faults.append(f'[{name}] fsd_accounted {values["fsd_accounted"]!r} is not this entry\'s mode {mode}')
    return entries, faults


def generator():
    spec = importlib.util.spec_from_file_location('generate_init_headroom', Path(__file__).with_name(
        'generate-init-headroom.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_receipt(r, evidence_root, platform_head):
    """The entry against the census it cites, re-derived as the generator
    derives it: the receipt at evidence_root/evidence is the recorded
    evidence_sha256; beside it (under the receipt's directory) are the two
    captures the receipt names by serial_sha256, each with its runner
    validation (validated-collection, that capture, the receipt's identity),
    and the runner identity whose sha256 is the receipt's identity_sha256.
    The generator's own extraction of those captures, under its own census
    rule (two distinct captures, one admitted_used), must give back the
    receipt byte for byte, and the generator's figures from them must be the
    entry's. The boot summaries in the receipt are never trusted alone.
    Everything read must lie inside --evidence-root (the pinned set): the
    reference is relative with no '..', and the receipt and every file used
    resolve (symlinks followed) inside the resolved root."""
    reference = PurePosixPath(r['evidence'])
    if reference.is_absolute() or '..' in reference.parts or not reference.parts:
        return [f'evidence {r["evidence"]!r} is not a relative path inside the evidence root (absolute, empty or "..")']
    try:
        root = evidence_root.resolve(strict=True)
    except OSError as error:
        return [f'evidence root {evidence_root} unreadable: {error.strerror or error}']

    def outside(file):
        return not file.resolve().is_relative_to(root)
    path = root / reference
    if outside(path):
        return [f'evidence receipt {path} resolves outside the evidence root {root}']
    try:
        raw = path.read_bytes()
    except OSError as error:
        return [f'evidence receipt {path} unreadable: {error.strerror or error}']
    if hashlib.sha256(raw).hexdigest() != r['evidence_sha256']:
        return [f'evidence receipt {path} is not the recorded evidence_sha256 {r["evidence_sha256"][:12]}']
    gen = generator()
    try:
        receipt = json.loads(raw)
        identity, boots, owner = receipt['identity'], receipt['boots'], receipt['owner']
        identity_sha256 = receipt['identity_sha256']
        named = [b['serial_sha256'] for b in boots]
    except (ValueError, KeyError, TypeError) as error:
        return [f'evidence receipt {path} unreadable as a census receipt: {error!r}']
    stale = []
    if identity_sha256 != r['identity_sha256']:
        stale.append('receipt identity_sha256 differs from the entry')
    for key, field in (('kernel', 'measured_kernel'), ('platform', 'measured_platform'),
                       ('features', 'measured_features'), ('accounted_profile', 'fsd_accounted'),
                       ('census_iso_sha256', 'census_iso_sha256'), ('kernel_elf_sha256', 'kernel_elf_sha256'),
                       ('init_elf_sha256', 'init_elf_sha256')):
        if identity.get(key) != r[field]:
            stale.append(f'receipt identity {key} {identity.get(key)!r} differs from entry {field} {r[field]!r}')
    if len(named) != 2:
        return stale + [f'receipt names {len(named)} captures, the census takes two']
    # The files under the receipt's directory, by content.
    found = {}
    for candidate in sorted(path.parent.rglob('*')):
        if candidate.is_file() and (candidate.name.endswith('.serial') or candidate.name == 'identity.json'):
            if outside(candidate):
                stale.append(f'{candidate} resolves outside the evidence root {root}; not used')
                continue
            found.setdefault(hashlib.sha256(candidate.read_bytes()).hexdigest(), candidate)
    identity_path = found.get(identity_sha256)
    if identity_path is None or identity_path.name != 'identity.json':
        return stale + [f'runner identity {str(identity_sha256)[:12]} the receipt names is not under {path.parent}']
    serials = []
    for digest in named:
        serial = found.get(digest)
        if serial is None or not serial.name.endswith('.serial'):
            return stale + [f'capture {str(digest)[:12]} the receipt names is not under {path.parent}']
        validation_path = serial.with_name(serial.name.removesuffix('.serial') + '.validation.json')
        if outside(validation_path):
            return stale + [f'validation {validation_path} resolves outside the evidence root {root}']
        try:
            validation = json.loads(validation_path.read_bytes())
        except (OSError, ValueError) as error:
            return stale + [f'validation {validation_path} unreadable: {error!r}']
        if (validation.get('disposition') != 'validated-collection' or validation.get('serial_sha256') != digest
                or validation.get('identity_sha256') != identity_sha256):
            return stale + [f'{serial} is not a validated collection of the receipt\'s identity ({validation_path})']
        # The generator assumes 256 MiB. Check the validated launch itself
        # before crediting its figures to that profile.
        driver = serial.with_suffix('.driver.log')
        results = serial.with_suffix('.results.json')
        if outside(driver) or outside(results):
            return stale + [f'{serial} driver or results resolve outside the evidence root']
        try:
            log = driver.read_bytes()
            inputs = {'.serial': digest, '.driver.log': hashlib.sha256(log).hexdigest(),
                      '.results.json': hashlib.sha256(results.read_bytes()).hexdigest()}
        except OSError as error:
            return stale + [f'{serial} missing driver or results: {error}']
        if validation.get('inputs_sha256') != inputs:
            return stale + [f'{serial} validation inputs_sha256 differs']
        launches = [line.split() for line in log.splitlines() if line.startswith(b'argv ')]
        prefix = [b'argv', b'nice', b'-n', b'10', b'qemu-system-x86_64']
        if len(launches) != 1 or launches[0][:len(prefix)] != prefix:
            return stale + [f'{driver} expected one census QEMU command']
        args = launches[0][len(prefix):]
        memory = [args[i:i+2] for i, arg in enumerate(args) if arg in (b'-m', b'--m')
                  or arg.startswith((b'-m=', b'--m='))]
        if memory != [[b'-m', b'256M']]:
            return stale + [f'{driver} expected -m 256M exactly once']
        serials.append(serial)
    try:
        measured_identity = json.loads(identity_path.read_bytes())
        extracted = [gen.extract(serial.read_bytes()) for serial in serials]
        gen.check_boots(serials, extracted)
        rebuilt = gen.receipt_bytes(owner, measured_identity, identity_sha256, extracted)
        expected = gen.figures(extracted)
    except (AssertionError, ValueError, KeyError, TypeError) as error:
        return stale + [f'the generator refuses the cited captures: {error!r}'[:300]]
    if rebuilt != raw:
        stale.append(f'evidence receipt {path} is not what the generator derives from its captures and identity')
    for key in FIGURES:
        if int(r[key]) != expected[key]:
            stale.append(f'{key} {r[key]} is not the census\'s {expected[key]}')
    if not stale and platform_head != r['measured_platform']:
        measured_manifest = identity_path.parent.parent / 'payload/files.tsv'
        stale.extend(check_platform_rebuild(root, platform_head, r, measured_identity, measured_manifest))
    return stale


def disk_manifest(path, expected, role):
    """Read the importer's complete path-to-content map, sealed by its runner."""
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f'{role} disk manifest differs from its runner identity')
    files = {}
    for line in raw.decode().splitlines():
        digest, tab, name = line.partition('\t')
        guest = PurePosixPath(name)
        if (not tab or not SHA.fullmatch(digest) or guest.root != '/' or guest.as_posix() != name
                or len(guest.parts) < 2 or '..' in guest.parts or '\t' in name or '\0' in name or name in files):
            raise ValueError(f'{role} disk manifest has a malformed or repeated path: {name!r}')
        files[name] = digest
    if not ENROLLMENT_PATHS < files.keys():
        raise ValueError(f'{role} disk manifest lacks enrollment or workload files')
    return files


def check_platform_rebuild(root, head, entry, measured_identity, measured_manifest):
    """Compare the admitted build-only replay with the sealed workload inputs."""
    if not COMMIT.fullmatch(head) or not SHA.fullmatch(entry['identity_sha256']):
        return ['cannot locate the Platform replay without a valid revision and runner identity']
    matched_fields = ('lab_interim_sha256', 'utils', 'console_consumer_sha256',
                      'validator_sha256', 'census_boot_inputs_sha256')
    for key in (*matched_fields, 'disk_files_sha256'):
        value = measured_identity.get(key)
        pattern = COMMIT if key == 'utils' else SHA
        if not isinstance(value, str) or not pattern.fullmatch(value):
            return [f'measured identity lacks a valid {key} for build-only replay']
    sizes = measured_identity.get('enrollment_file_sizes')
    if (not isinstance(sizes, dict) or sizes.keys() != ENROLLMENT_PATHS
            or any(type(size) is not int or size <= 0 for size in sizes.values())):
        return ['measured identity lacks both enrollment file sizes for build-only replay']
    prebuilt = measured_identity.get('prebuilt_platform_files')
    importer = prebuilt.get('fixture-import.elf') if isinstance(prebuilt, dict) else None
    if not isinstance(importer, str) or not SHA.fullmatch(importer):
        return ['measured identity lacks the fixture-import ELF digest for build-only replay']
    relative = Path('platform-rebuilds') / head / entry['identity_sha256']
    build_path = root / relative / 'BUILD-COMPLETE.json'

    def pinned_file(path):
        if not path.resolve().is_relative_to(root):
            raise ValueError(f'{path} resolves outside the evidence root {root}')
        if not path.is_file():
            raise ValueError(f'{path} is missing or is not a regular file')
        return path

    try:
        build = json.loads(pinned_file(build_path).read_bytes())
        if not isinstance(build, dict) or build.get('disposition') != 'PREPARED_NO_QEMU':
            return ['Platform replay has no successful PREPARED_NO_QEMU build record']
        identity = build.get('identity')
        if not isinstance(identity, dict):
            return ['Platform replay has no build identity']
        for key, expected in (('platform', head), ('kernel', entry['measured_kernel']),
                              ('features', entry['measured_features']), ('accounted_profile', entry['fsd_accounted'])):
            if identity.get(key) != expected:
                return [f'Platform replay identity {key} differs from the required identity']
        stale = [f'Platform replay identity {key} differs from the required identity'
                 for key in (*matched_fields, 'enrollment_file_sizes', 'prebuilt_platform_files')
                 if identity.get(key) != measured_identity[key]]
        for role, name in (('kernel', 'absd-kernel'), ('init', 'init.elf')):
            key = f'{role}_elf_sha256'
            with pinned_file(build_path.with_name(name)).open('rb') as elf:
                actual = hashlib.file_digest(elf, 'sha256').hexdigest()
            if actual != identity.get(key):
                stale.append(f'replayed {role} ELF differs from the build record')
            elif actual != entry[key]:
                stale.append(f'replayed {role} ELF differs from the measured ELF '
                             f'({actual[:12]} vs {entry[key][:12]})')
        measured = disk_manifest(pinned_file(measured_manifest), measured_identity['disk_files_sha256'], 'measured')
        replay = disk_manifest(pinned_file(build_path.with_name('files.tsv')), identity.get('disk_files_sha256'),
                               'replay')
        stale.extend(f'replayed disk file differs from the measurement: {name}'
                     for name in sorted((measured.keys() | replay.keys()) - ENROLLMENT_PATHS)
                     if measured.get(name) != replay.get(name))
        return stale
    except (OSError, ValueError, RuntimeError) as error:
        return [f'Platform {head[:12]} requires a pinned build-only replay at {relative}: {error}']


def git(tree, *args):
    return subprocess.run(['git', '-C', str(tree), *args], capture_output=True, text=True)


def features(text):
    return {name for name in re.split(r'[, \t]+', text) if name}


CLAIM = ('source-default profile; build environment not judged; same tracked kernel tree, same Platform census '
         'build inputs by exact source or workload replay (measured at {entries}), '
         'an entry for every source-default mode, same served features, figures as '
         'their cited census receipts; assumes the '
         'pinned dev-env toolchain image; not claimed: served-image bytes, caller-supplied init input, the toolchain')
# Best-effort diagnostic only: known channels that would make this process's
# resolution differ from the source default. Set at all (even empty) counts.
OVERRIDE_CHANNELS = ('ABSD_FSD_ACCOUNTED', 'EXTERNAL_KERNEL_FEATURES', 'MAKEFLAGS', 'MFLAGS', 'MAKEOVERRIDES',
                     'GNUMAKEFLAGS', 'MAKEFILES', 'SERVED_FLAGS', 'ABSD_SERVED_FAULT_QUALIFICATION')


class Unjudgeable(Exception):
    pass


def override_channels(environ):
    return [f'{n} is set ({environ[n]!r})' for n in OVERRIDE_CHANNELS if n in environ]


def default_mode(kernel):
    """build.rs's own fallback for an unset ABSD_FSD_ACCOUNTED."""
    found = re.findall(r'env::var\("ABSD_FSD_ACCOUNTED"\)\s*\.unwrap_or_else\(\|_\|\s*"([01])"\.into\(\)\)',
                       (kernel / 'build.rs').read_text())
    if len(found) != 1:
        raise Unjudgeable('cannot read the ABSD_FSD_ACCOUNTED default from build.rs')
    return found[0]


SERVED_OPTIONS = 'DURABLE_OPTIONS=served'
# A non-served durable image as the decks build it (importer and `net fsd` steps).
NON_SERVED_OPTIONS = 'DURABLE_OPTIONS=net fsd'


def served_profile(platform, options=SERVED_OPTIONS):
    """The features and declared ABSD_FSD_ACCOUNTED (None when the platform
    declares none) that served_kernel.py main() hands make for an image with
    `options` in the source-default profile (no flags), from its own code;
    make itself is not run."""
    spec = importlib.util.spec_from_file_location('served_kernel', platform / 'scripts/served_kernel.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    captured = []

    class Capture:
        def __getattr__(self, name):
            return getattr(subprocess, name)

        @staticmethod
        def call(args, **_):
            captured.append([str(a) for a in args])
            return 0
    module.subprocess = Capture()
    try:
        rc = module.main([options])
    except (ValueError, SystemExit) as error:
        raise Unjudgeable(f'served_kernel.py refused the source-default profile: {error}')
    found = [a.split('=', 1)[1] for args in captured for a in args if a.startswith('EXTERNAL_KERNEL_FEATURES=')]
    if rc != 0 or len(captured) != 1 or len(found) != 1:
        raise Unjudgeable('served_kernel.py did not resolve one feature set')
    modes = {a.split('=', 1)[1] for a in captured[0] if a.startswith('ABSD_FSD_ACCOUNTED=')}
    if len(modes) > 1 or not modes <= {'0', '1'}:
        raise Unjudgeable(f'served_kernel.py declared an unusable served mode: {sorted(modes)}')
    return found[0], (modes.pop() if modes else None)


def check(kernel, platform, platform_head, candidate_features, required, images, evidence_root=EVIDENCE_ROOT):
    """STALE reasons, each prefixed with its entry; `required` maps each
    source-default mode to where it came from. A record-wide format fault
    is reported alone: no entry is judged."""
    entries, faults = record(kernel / RECORD)
    if faults:
        return [f'record: {why}' for why in faults]
    platform_diff = git(platform, 'diff', '--no-ext-diff', '--quiet', platform_head, '--')
    platform_clean = (COMMIT.fullmatch(platform_head) and platform_diff.returncode == 0)
    stale = []
    for mode, source in sorted(required.items()):
        if mode not in entries:
            stale.append(f'[{ENTRIES[mode]}]: no entry for ABSD_FSD_ACCOUNTED={mode} ({source})')
    for name in images:
        if name.split('.')[0] not in [ENTRIES[m] for m in entries]:
            stale.append(f'--image {name}: the record has no [{name.split(".")[0]}] entry')
    for mode, r in sorted(entries.items()):
        entry_images = {n.split('.', 1)[1]: p for n, p in images.items() if n.split('.')[0] == ENTRIES[mode]}
        stale += [f'[{ENTRIES[mode]}]: {why}' for why in check_entry(kernel, candidate_features, mode, r,
                                                                       entry_images)]
        if not platform_clean:
            stale.append(f'[{ENTRIES[mode]}]: cannot confirm a clean tracked Platform tree at HEAD')
        stale += [f'[{ENTRIES[mode]}]: {why}' for why in check_receipt(r, evidence_root, platform_head)]
    return stale


def check_entry(kernel, candidate_features, accounted, r, images):
    stale = []
    for key in ('measured_kernel', 'measured_platform'):
        if not COMMIT.fullmatch(r.get(key, '')):
            stale.append(f'{key} is not a commit id: {r.get(key)!r}')
    for key in ('identity_sha256', 'census_iso_sha256', 'kernel_elf_sha256', 'init_elf_sha256'):
        if not SHA.fullmatch(r.get(key, '')):
            stale.append(f'{key} not recorded: {r.get(key)!r}')
    if stale:
        return stale
    measured = r['measured_kernel']
    if git(kernel, 'cat-file', '-e', measured + '^{commit}').returncode != 0:
        stale.append(f'measured kernel {measured} is not in the candidate history')
    else:
        diff = git(kernel, 'diff', '--name-only', measured, '--', '.', f':(exclude){RECORD}')
        if diff.returncode != 0:
            stale.append(f'kernel diff against {measured} failed: {diff.stderr.strip()}')
        elif diff.stdout.strip():
            changed = diff.stdout.split()
            stale.append(f'kernel differs from measured {measured[:12]} in {len(changed)} file(s), e.g. {changed[0]}')
    measured_set = features(r.get('measured_features', ''))
    if CENSUS_ONLY not in measured_set:
        stale.append(f'measured_features lacks {CENSUS_ONLY}: not a census build')
    if measured_set - {CENSUS_ONLY} != features(candidate_features):
        stale.append(f'features differ: measured {sorted(measured_set - {CENSUS_ONLY})}, '
                     f'candidate {sorted(features(candidate_features))}')
    if r.get('fsd_accounted') != accounted:
        stale.append(f'mode differs: measured ABSD_FSD_ACCOUNTED={r.get("fsd_accounted")}, entry is for {accounted}')
    for name, path in images.items():
        got = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        if got != r[f'{name}_elf_sha256']:
            stale.append(f'{name} image {got[:12]} is not measured {r[f"{name}_elf_sha256"][:12]}')
    return stale


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--platform', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--image', action='append', default=[], metavar='ENTRY.kernel=ELF|ENTRY.init=ELF')
    parser.add_argument('--evidence-root', type=Path, default=EVIDENCE_ROOT,
                        help='directory the entries\' evidence references are relative to (default %(default)s)')
    a = parser.parse_args(argv)
    images = {}
    allowed = [f'{e}.{n}' for e in ENTRIES.values() for n in ('kernel', 'init')]
    for item in a.image:
        name, _, path = item.partition('=')
        if name not in allowed or not path or name in images:
            parser.error(f'--image {item!r}: one ENTRY.kernel=ELF and one ENTRY.init=ELF per entry at most '
                         '(ENTRY legacy or accounted)')
        images[name] = path
    overrides = override_channels(os.environ)
    if overrides:
        for reason in overrides:
            print('OVERRIDE', reason)
        print('INIT HEADROOM IDENTITY NOT JUDGED: override channel in play (' + ', '.join(
            r.split()[0].split('=')[0] for r in overrides) + '); best-effort diagnostic: run under env -i PATH=/usr/bin:/bin')
        return 2
    try:
        required = {}
        candidate = None
        for options, image in ((SERVED_OPTIONS, 'served'), (NON_SERVED_OPTIONS, 'non-served')):
            features_found, accounted = served_profile(a.platform.resolve(), options)
            if candidate is not None and features_found != candidate:
                raise Unjudgeable(f'served_kernel.py gave different features for {options}')
            candidate, source = features_found, f'platform {image} default'
            if accounted is None:
                accounted, source = default_mode(a.kernel.resolve()), 'build.rs default; platform declares none'
            if source not in required.setdefault(accounted, []):
                required[accounted].append(source)
        required = {mode: ', '.join(sources) for mode, sources in required.items()}
    except Unjudgeable as why:
        print(f'INIT HEADROOM IDENTITY NOT JUDGED: {why}')
        return 2
    for mode, source in sorted(required.items()):
        print(f'SOURCE-DEFAULT PROFILE mode ABSD_FSD_ACCOUNTED={mode} ({source}) features={candidate}')
    platform_head = git(a.platform, 'rev-parse', 'HEAD').stdout.strip()
    stale = check(a.kernel.resolve(), a.platform.resolve(), platform_head, candidate, required, images, a.evidence_root)
    for reason in stale:
        print('STALE', reason)
    entries, faults = record(a.kernel.resolve() / RECORD)
    for mode, r in sorted(entries.items()) if not faults else ():
        name = ENTRIES[mode]
        verdict = 'STALE' if any(why.startswith(f'[{name}]') for why in stale) else 'CURRENT'
        method = ('; pinned workload replay matched'
                  if verdict == 'CURRENT' and platform_head != r['measured_platform'] else '')
        print(f'ENTRY [{name}] ABSD_FSD_ACCOUNTED={mode} {verdict} (measured at '
              f'{r.get("measured_kernel", "?")[:12]}/{r.get("measured_platform", "?")[:12]}{method})')
    claim = CLAIM.format(entries=', '.join(f'[{ENTRIES[m]}] {r.get("measured_kernel", "?")[:12]}/'
                                           f'{r.get("measured_platform", "?")[:12]}' for m, r in sorted(entries.items())))
    print('INIT HEADROOM IDENTITY ' + ('STALE' if stale else 'CURRENT') + f' (claim: {claim})')
    return 1 if stale else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
