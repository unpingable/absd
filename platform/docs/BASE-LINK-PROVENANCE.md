# Base image link provenance

The operator assembler requires a sibling `.map` for each ELF command,
port and served worker. This includes the private HTTPS fetch opt-in,
whose application build receipt is also required. A missing or changed
map requires a rebuild through the ordinary producer. The map and
provenance sidecars are host build outputs.

Rust producers use rustc's GNU LLD driver with `-Map` at the final link.
Rust's binary dep-info supplies the rlibs that feed LTO, including the
staged standard library. Each rlib's compile record binds the archive
digest to its manifest and compiler input digests. The link record also
attributes surviving Rust objects to the corresponding compile records.
The Clang wrapper emits dependency data for native objects compiled by
Cargo build scripts. It indexes the resulting compiler records by object
digest, which also identifies an object after renaming or archiving.
When staging a stripped binary, the copy step verifies that stripping
the recorded executable produces the installed bytes.

C ports retain the map already written by `absd-cc`. The installer
normalizes the build, kit and adapter prefixes using the same tokens
as the independent Picolibc relink audit. Base admission requires the
stripped ELF pin and the map digest from the audited C-port link,
including its bound input and member-table records.

Receipts assume custody of the producer's build directory and toolchain.
They describe observed compiler and linker inputs. Independent source
correspondence relies on custody of the builder and toolchain. Preserve
the exact receipts and maps when transferring a qualified build.

## Pre-map release verification

The historical list for `absd-preview-3-staging` records the exact ELF
paths and hashes from platform `a457714785784b2d14b0dbe0c56dcf21e8e5d54e`.
The source records are the retained a457 recipient `BLANK-DISK.json` and
stock `OPERATOR-BUILD.json`. The exemption list includes their digests.
The base licence policy pins the exemption list's SHA-256.

Run `python3 -I scripts/operator_image.py verify-historical-base FILE`
on the retained recipient disk file. It checks the disk digest, scans
the ordinary base file policy and compares the complete ELF set against
the list. Worker rows document the historical build inputs kept outside
that disk. Fresh operator and release builds always enter the map gate.
