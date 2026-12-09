#!/usr/bin/env python3
"""Exercise real build.rs record validation and its per-mode construction
bound in a plain source tree (no .git)."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

root_source = Path(__file__).resolve().parents[1]
make_db = subprocess.run(["make", "-qp"], cwd=root_source, capture_output=True,
                         text=True, timeout=10)
assert "\n.DEFAULT_GOAL := provenance-check\n" in make_db.stdout, "bare make default goal changed"

ENTRY = """ram_mib = 256
admitted_used = 58
startup_peak = 63
steady_peak = 63
life_peak = 63
margin = 10
headroom = 15
evidence = "synthetic host fixture"
evidence_sha256 = "{ones}"
margin_reason = "synthetic host fixture"
measured_kernel = "{k}"
measured_platform = "{p}"
measured_features = "frame-admission-v0,e24-headroom,e24-init-census"
fsd_accounted = "0"
identity_sha256 = "{zeros}"
census_iso_sha256 = "{zeros}"
kernel_elf_sha256 = "unrecorded"
init_elf_sha256 = "unrecorded"
""".format(zeros="0" * 64, ones="1" * 64, k="a" * 40, p="b" * 40)
LEGACY = "[legacy]\n" + ENTRY
ACCOUNTED = "[accounted]\n" + ENTRY.replace('fsd_accounted = "0"', 'fsd_accounted = "1"')
RECORD = "# Synthetic parser fixture, no measured-runtime claim.\n" + LEGACY + ACCOUNTED

USER_IMAGE_MIN = 0x0000_0080_0000_0000 + 0x0040_0000  # abi/src/layout.rs


def init_elf(pages):
    """A minimal static x86-64 ELF: one R+X PT_LOAD of `pages` pages at the
    user image base; its construction charge grows with `pages`."""
    header = (b'\x7fELF' + bytes([2, 1, 1]) + bytes(9)
              + struct.pack('<HHIQQQIHHHHHH', 2, 62, 1, USER_IMAGE_MIN + 0x100, 64, 0, 0, 64, 56, 1, 0, 0, 0))
    length = 64 + 56
    program = struct.pack('<IIQQQQQQ', 1, 5, 0, USER_IMAGE_MIN, USER_IMAGE_MIN, length, pages * 4096, 4096)
    return header + program


def with_admitted(entry, admitted):
    """`entry` with admitted_used and every peak moved so the headroom
    derivation still holds (headroom 15 = growth 5 + margin 10)."""
    for key, value in (('admitted_used', admitted), ('startup_peak', admitted + 5),
                       ('steady_peak', admitted + 5), ('life_peak', admitted + 5)):
        entry = '\n'.join(f'{key} = {value}' if line.startswith(key + ' = ') else line
                          for line in entry.split('\n'))
    return entry

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="absd-headroom-check-") as tmp:
    root = Path(tmp)
    # A plain source snapshot: no .git anywhere above the fixture either.
    assert subprocess.run(["git", "-C", str(root), "rev-parse"], capture_output=True).returncode != 0
    (root / "budgets").mkdir()
    budget = root / "budgets/served-init-headroom.toml"

    def run(text):
        budget.write_text(text)
        return subprocess.run([str(binary), "--check-served-init-headroom"],
                              cwd=root, env={"PATH": os.environ["PATH"]},
                              capture_output=True, text=True, timeout=10)
    failures = []

    def case(name, check):
        """Run one named case; every case runs, and any failure fails the test."""
        try:
            check()
            print(f"PASS {name}")
        except Exception as error:  # noqa: BLE001 - report and continue
            failures.append(name)
            print(f"FAIL {name}: {type(error).__name__}: {str(error)[-400:]}")

    def refused(result, text):
        assert result.returncode != 0 and text in result.stderr, result.stdout + result.stderr

    def record_ok():
        fresh = run(RECORD)
        assert fresh.returncode == 0, fresh.stderr
        assert "INIT HEADROOM RECORD OK: entries legacy, accounted" in fresh.stdout, fresh.stdout
    case("record with both entries parses", record_ok)
    case("wrong derivation refused",
         lambda: refused(run(RECORD.replace("headroom = 15", "headroom = 14", 1)), "[legacy] refused"))
    case("missing identity refused",
         lambda: refused(run(RECORD.replace('fsd_accounted = "0"\n', "")), "[legacy]: missing fsd_accounted"))
    case("legacy source-digest key refused",
         lambda: refused(run(RECORD + 'init_sources_sha256 = "{}"\n'.format("0" * 64)),
                         "[accounted]: unknown key init_sources_sha256"))
    case("single-entry record refused",
         lambda: refused(run(ENTRY), "outside a [legacy] or [accounted] entry"))
    case("entry naming another mode refused",
         lambda: refused(run("[accounted]\n" + ENTRY), "fsd_accounted is not this entry's mode"))
    case("duplicate entry refused", lambda: refused(run(LEGACY + LEGACY), "duplicate entry [legacy]"))

    # The external-build construction-charge bound, per FSD mode
    # (--check-served-init-bound runs the same check on one init ELF, in the
    # mode ABSD_FSD_ACCOUNTED selects as external-build does).
    elf = root / "init.elf"

    def bound(text, mode, pages, census=False):
        budget.write_text(text)
        elf.write_bytes(init_elf(pages))
        env = {"PATH": os.environ["PATH"]}
        if census:  # as Cargo sets it for a build with the e24-init-census feature
            env["CARGO_FEATURE_E24_INIT_CENSUS"] = "1"
        if mode is not None:
            env["ABSD_FSD_ACCOUNTED"] = mode
        return subprocess.run([str(binary), "--check-served-init-bound", str(elf)],
                              cwd=root, env=env, capture_output=True, text=True, timeout=10)

    def accounted(admitted):
        return "[accounted]\n" + with_admitted(ACCOUNTED.split("\n", 1)[1], admitted)
    # Calibrate: the charge of a one-page image, then size an image whose
    # charge is exactly 65, the legacy `net fsd` init charge of the W4 defect.
    # Without a working bound check the size is unknown: the bound cases fail.
    sizes = {}

    def calibrate():
        small = bound(with_admitted(LEGACY, 200) + accounted(200), "0", 1)
        assert small.returncode == 0 and "INIT CONSTRUCTION BOUND OK mode=0 (legacy)" in small.stdout, \
            small.stdout + small.stderr
        sizes["pages"] = 1 + 65 - int(small.stdout.split("charge=")[1].split()[0])
    case("bound check runs on a synthetic init ELF", calibrate)
    pages = sizes.get("pages", 1)
    w4 = with_admitted(LEGACY, 65) + accounted(64)

    def legacy_ok():
        # A legacy (`net fsd`) image passes against its own entry (65),
        # though it exceeds the accounted entry's bound (64).
        result = bound(w4, "0", pages)
        assert result.returncode == 0, result.stdout + result.stderr
        assert "INIT CONSTRUCTION BOUND OK mode=0 (legacy) charge=65 admitted_used=65" in result.stdout, \
            result.stdout
        # The unset default is build.rs's legacy mode, as for a non-served deck image.
        result = bound(w4, None, pages)
        assert "mode=0 (legacy) charge=65 admitted_used=65" in result.stdout, result.stdout + result.stderr
    case("legacy net fsd image (charge 65) passes against its own entry (65)", legacy_ok)
    case("over-bound accounted image refused",
         lambda: refused(bound(w4, "1", pages),
                         "stale for ABSD_FSD_ACCOUNTED=1 (accounted): init's construction charge 65 exceeds "
                         "the measured ownership at admission 64"))
    case("over-bound legacy image refused",
         lambda: refused(bound(w4, "0", pages + 1),
                         "stale for ABSD_FSD_ACCOUNTED=0 (legacy): init's construction charge 66 exceeds "
                         "the measured ownership at admission 65"))

    def accounted_at_bound():
        result = bound(w4, "1", pages - 1)
        assert "INIT CONSTRUCTION BOUND OK mode=1 (accounted) charge=64 admitted_used=64" in result.stdout, \
            result.stdout + result.stderr
    case("accounted image at its own bound passes", accounted_at_bound)
    # A mode with no entry refuses, whatever the image: never another mode's bound.
    case("legacy mode without a [legacy] entry refused",
         lambda: refused(bound(accounted(200), "0", 1),
                         "has no entry for ABSD_FSD_ACCOUNTED=0 ([legacy]): refusing to build"))
    case("legacy default (unset) without a [legacy] entry refused",
         lambda: refused(bound(accounted(200), None, 1),
                         "has no entry for ABSD_FSD_ACCOUNTED=0 ([legacy]): refusing to build"))
    case("accounted mode without an [accounted] entry refused",
         lambda: refused(bound(with_admitted(LEGACY, 200), "1", 1),
                         "has no entry for ABSD_FSD_ACCOUNTED=1 ([accounted]): refusing to build"))
    # The census runner's lab interim record, as retained from the W4 census
    # (w4-headroom-modes-20261205/staging/interim-preview.toml, byte for byte):
    # legacy LAB BOOTSTRAP admitted 66, peaks 71, zero evidence hash.
    lab = (root_source / "tests/fixtures/init-headroom-lab-interim.toml").read_text()
    case("lab interim record refused for an ordinary E24 mode-0 net fsd construction check",
         lambda: refused(bound(lab, "0", pages),
                         "[legacy]: lab bootstrap entry (not a measurement): only an e24-init-census build"))
    case("lab interim record refused for an ordinary E24 accounted build",
         lambda: refused(bound(lab, "1", pages - 1), "lab bootstrap entry (not a measurement)"))
    case("lab interim record refused by the record check",
         lambda: refused(run(lab), "lab bootstrap entry (not a measurement)"))

    def zero_evidence():
        result = bound(w4.replace('evidence_sha256 = "{}"'.format("1" * 64),
                                  'evidence_sha256 = "{}"'.format("0" * 64), 1), "0", pages)
        assert result.returncode != 0 and "lab bootstrap entry" in result.stderr, result.stdout + result.stderr
    case("all-zero evidence hash alone marks a lab entry", zero_evidence)

    def census_accepts():
        result = bound(lab, "0", pages, census=True)
        assert result.returncode == 0, result.stdout + result.stderr
        assert "INIT CONSTRUCTION BOUND OK mode=0 (legacy) charge=65 admitted_used=66" in result.stdout, \
            result.stdout
    case("census build (e24-init-census) accepts the lab interim record", census_accepts)

    def measured_ok():
        # A measured entry (nonzero evidence hash, no lab label) passes as before.
        result = bound(w4, "0", pages)
        assert result.returncode == 0, result.stdout + result.stderr
    case("measured entry with a nonzero evidence hash passes", measured_ok)
if failures:
    print(f"INIT HEADROOM RECORD CHECK FAILED: {len(failures)} case(s): " + "; ".join(failures))
    sys.exit(1)
print("INIT HEADROOM RECORD CHECK: plain source tree (no git) PASS; all record and per-mode bound cases pass")
