# Boot ELF and full debug artifact

Ordinary `make` ISO targets and their supporting scripts use
`scripts/boot_iso.py`. Build the kernel once. Packaging copies its original
linked ELF unchanged to `<image>.iso.kernel.debug` and installs only GNU
`objcopy --strip-debug` output at `/boot/absd-kernel` in the ISO. The original
compiler output is not modified. `<image>.iso.kernel.json` binds the original,
full debug and boot hashes and lengths, ELF metadata, and packaging tool
identities. Suite kernels use `.suite-kernel.debug` and `.suite-kernel.json`.
These sidecars stay beside the ISO, outside its filesystem. Keep them together.
The `.debug` file is a full ELF, suitable for symbolization and DWARF inspection;
it is not an `--only-keep-debug` derivative.

`boot_kernel.py verify --boot BOOT --debug FULL --manifest RECORD` checks the
correspondence again using LLVM's ELF reader, GNU objcopy and GRUB admission.
The producer records entry, every program header and its bytes, PT_LOAD
addresses, sizes, flags, alignment and bytes, raw note sections, and the exact
Multiboot2 header even when it is outside a load segment. It validates section
table extents, names, symbol-table layout and links. Verification also regenerates
the permitted transformation and compares every boot byte. `--strip-all`, changed
loaded bytes, missing or substituted sidecars, and an already stripped staging
input without its matching original are refused. `boot_iso.py` never modifies
its input tree: it strips into a private copy beside the output ISO, so one
staging tree can produce several ISOs and keeps the full ELF a later copy needs.
An already stripped input is accepted only with its own matching bound sidecars
beside the output, and repacking then preserves that full debug artifact.

Section headers are deliberately not claimed identical: removing DWARF changes
the section inventory and indices. The record contains both inventories. GRUB
2.12's [Multiboot ELF loader](https://github.com/rhboot/grub2/blob/grub-2.12/grub-core/loader/multiboot_elfxx.c)
reads the section table and address-zero sections as well as program segments.
Consequently, equality of PT_LOAD alone does not establish boot correspondence,
and retaining full DWARF in the boot ELF consumes loader memory unnecessarily.
The full original remains available separately.

Packaging tests run real binutils, LLVM, GRUB and xorriso without a guest:

```
python3 -I -B scripts/test_boot_kernel.py
```

They cover a fixture with both Multiboot2 and note metadata outside PT_LOAD,
loaded-byte and entry substitutions, metadata changes, invalid section offsets,
artifact substitution, owner-only modes, an actual ISO repack, several ISOs
from one unchanged tree in either order, and visible caller refusals. These tests
qualify packaging behavior. A boot claim additionally requires the actual
packaged ISO at the supported RAM configuration; a successful host transformation
alone does not establish a guest boot or an operator qualification result.

## Kernel binary build gate

Run the host-side link check from the kernel checkout with a caller-owned
scratch directory. The check requires the pinned Rust toolchain, Make,
GNU readelf, LLVM 18 readobj, and grub-file.

```sh
python3 -B -I scripts/check-kernel-build.py --work "$scratch"
```

The checker runs the ordinary x86 `make build` recipe once with default
Cargo features and once with `frame-admission-v0`. It uses a new target
directory for each build and removes it afterward. Both builds run offline
with the checked-in lockfile. A successful Cargo invocation must report
the executable in its own target directory and the expected features.
The checker validates each linked ELF through the boot artifact inspector,
including GRUB's Multiboot2 check, and reports the GNU build ID and full ELF
SHA256. The final PASS requires distinct artifacts and both profiles to pass.
This is a compile, link, and static artifact check. Guest boot and runtime
behavior require native evidence.
