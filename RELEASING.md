# Developer Preview 4 source and media

The assembly tool uses the exact commits and filters in its configuration.
It writes a source manifest containing the original and exported tree IDs
and generates a source inventory from each component's provenance data.
The assembly check compares the tree IDs from two independent runs
of the assembler.

The assembly report records component pins, private material findings,
source readiness, and linked-input notice coverage. A release needs every
one of them clear. The export excludes the other-project inputs for the
full integration profile. The adjacent Utils tree keeps the exact runtime
source, Cargo inputs, tests and manual pages. The build checks that
curated tree against the pinned original commit and the source manifest.

For the QEMU operator/core medium, construct and validate the
operator ISO, enrollment ISO and credential-free blank disk. Bind each
to the same kernel, platform and Utils identities and to the exact build
inputs. Run the linked-input notices check for those bytes and include
the corresponding source required by the boot components. The generated
source inventory does not cover links made by a later build.

## Rebuild the boot ISOs

Follow the [core Platform build](README.md#build-the-core-platform-and-ssh-server)
in one extraction of the source archive. Set `REBUILT_PLATFORM` to that
extraction's `platform/` directory. It supplies `sshd.elf`, `absd-fsd.elf`,
`absd-logd.elf`, `fixture-import.elf` and `absd-enroll.elf`.

With the pinned kernel and stock host GRUB tools available, run the media
builder from a second, pristine extraction. Set `FRESH_MEDIA` to an unused
output path. Use `-` for a fresh build.

```sh
python3 -I -B tools/build-preview3-source-media.py . \
    "$REBUILT_PLATFORM" - "$FRESH_MEDIA"
```

The wrapper records the source tuple, the five supplied ELF digests, the
embedded kernel catalog and both ISO digests in `REBUILT-MEDIA.json`. Supply
an existing same-tuple media reference in place of `-` to compare the new
artifacts with its exact worker and ISO digests.

`RELEASE-SET.json` binds the kit, source archive, notice archives and
native C audit receipt to the source tuple. Rehearsal evidence must
identify the exact staged kit.

To compare your output, set `REHEARSED_KIT` to the verified, extracted kit
and run both checks.

```sh
cmp "$REHEARSED_KIT/operator.iso" "$FRESH_MEDIA/operator.iso" &&
  cmp "$REHEARSED_KIT/enroll.iso" "$FRESH_MEDIA/enroll.iso"
```

Both checks must succeed to reuse the ISO portion of the rehearsal evidence.
Rehearse a different media set separately.

Rehearse the quickstart against the complete asset set before release.
Record the exact QEMU profile, the guest C compile and run, and the
source and executable readback after a clean restart.

## Native C correspondence

Use the same assembled archive for the media build, the native C
audit and the release set. Its manifest records Platform at the
release commit and at `0258024f`. The native C eligibility list pins both
curated trees. The audit checks the archive against the two commits,
including file contents, executable bits and symlinks. It allows only
the manifest's hash-bound edits on paths eligible for editing. The
verbatim paths include the kit build scripts, Rust patches and pins,
compiler targets, and the vendored Rust literal escaper.

Run the image audit (`platform/scripts/native-c-image-audit.py`) on the
Platform checkout that built the blank disk.
Keep its staged Utils manual sources and the build's
`ABSD_HTTPS_DOCUMENT` setting. Pass the carrier's `STOCK-PLAN.json` as
`--install-manifest`. The audit compares its file map with the paths
authorized by reviewed source and verifies every file on the disk against
that map. The kit contains the exact plan. The release stager checks its
digest against the audit and binds it to the disk, eligibility list and
source archive.

The download includes `NATIVE-C-AUDIT.txt` and `RELEASE-SET.json` in
`SHA256SUMS.source`. The audit receipt carries the image audit's verdicts,
exact trust boundary and measured archive and stock-plan digests.
The `#121 CLEARANCE` line reports whether the image passed the technical
checks for lifting the hold after the port-table update, `#121 PUBLICATION`
reports whether it also passed the publication checks for eligible files,
notices and sources, and `AUDIT-GAP` records the absence of a separate
`release-manifest.toml` cross-check for this kit.

The archive carries the tools from the source assembly, including the
eligibility-list pin. The build pins the audit receipt when it seals the
kit and release set.

The [build route and known limitations](README.md#known-limitations)
describe the scope of the LLVM and Picolibc source correspondence.

## Verify the published disk and plan

In a directory containing the complete download, substitute the
independently supplied SHA-256 for `SHA256SUMS` below in place of
`DIGEST`. Use a POSIX shell, GNU coreutils, `tar` with gzip support,
`xz` and Python 3.11 or newer. Allow space for the extracted kit and
a temporary 2 GiB raw image, and memory for the installed files read
by the kit's Python filesystem reader.

The commands check both download lists with `sha256sum`, unpack the
verified kit and use `xz` to expand the disk. The Python block compares
the raw disk digest with the kit manifest, the release set and the audit's
`#121 PUBLICATION` line. It compares the plan digest with the kit manifest,
the release set and the audit's `INSTALL-MANIFEST` line. Finally it uses
the kit's `absd-try.py` functions `read_tree` and `check_blank` to compare
the full map of current file paths and contents with `STOCK-PLAN.json`
and check the disk's blank state. No guest or build environment is needed.

```sh
(
    set -eu
    printf '%s\n' 'DIGEST  SHA256SUMS' | sha256sum -c --strict -
    sha256sum -c --strict SHA256SUMS
    sha256sum -c --strict SHA256SUMS.source
    work=$(mktemp -d ./plan-readback.XXXXXX)
    trap 'rm -rf -- "$work"' EXIT
    mkdir "$work/kit"
    tar -xzf absd-preview-4-operator.tar.gz -C "$work/kit"
    xz -dc "$work/kit/disk.img.xz" > "$work/disk.img"
    python3 -I -B - "$work" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys
import tomllib

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def require(condition, message):
    if not condition:
        raise SystemExit(message)

work = Path(sys.argv[1])
kit = work / "kit"
raw = work / "disk.img"
plan = kit / "STOCK-PLAN.json"
audit = Path("NATIVE-C-AUDIT.txt")
manifest = tomllib.loads((kit / "MANIFEST.toml").read_text())["assets"]
coverage = json.loads(Path("RELEASE-SET.json").read_text())["disk_notice_coverage"]["native_c"]
require(digest(audit) == coverage["audit_sha256"], "audit record differs")
lines = audit.read_text().splitlines()

raw_sha = digest(raw)
require(raw.stat().st_size == manifest["disk"]["raw_bytes"]
        and raw_sha == manifest["disk"]["raw_sha256"] == coverage["raw_disk_sha256"],
        "published raw disk differs from the kit manifest or release set")
publication = [line for line in lines if line.startswith("#121 PUBLICATION:")]
require(len(publication) == 1 and re.fullmatch(
    rf"#121 PUBLICATION: ELIGIBLE \(release absd-preview-4, image sha256 {raw_sha}, "
    r"list sha256 [0-9a-f]{64}, every source attachment in the bundle\)", publication[0]),
    "audited raw disk differs or its publication verdict is missing")

plan_sha = digest(plan)
require(plan_sha == manifest["stock_plan"]["sha256"] == coverage["stock_plan_sha256"],
        "published plan differs from the kit manifest or release set")
install = [line for line in lines if line.startswith("INSTALL-MANIFEST ")]
require(install == [f"INSTALL-MANIFEST STOCK-PLAN.json sha256 {plan_sha}"], "audited plan differs")

reader = runpy.run_path(str(kit / "absd-try.py"))
tree = reader["read_tree"](raw)
reader["check_blank"](tree, "absd-preview-4")
require({path: hashlib.sha256(data).hexdigest() for path, data in tree.items()}
        == json.loads(plan.read_text())["files"], "published disk contents differ from the plan")
print("PUBLISHED PLAN AND DISK MATCH", plan_sha)
PY
)
```

A successful run ends with `PUBLISHED PLAN AND DISK MATCH` and the plan
digest. If a check fails, stop and obtain a fresh verified download. This
procedure checks correspondence with the published plan and audit receipt.
Use the [boot ISO rebuild procedure](#rebuild-the-boot-isos) to compare
rebuilt ISOs. Rerunning the image audit requires the pinned build inputs
described above. The [disk image limitation](README.md#known-limitations)
explains why raw disk digests differ between builds.
