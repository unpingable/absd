# Optional DOS application

Status is **demonstrated in development**. The separate `dos` package
contains the ABSD game-profile DOSBox executable, its notices and the
materials to rebuild it. The base operator image uses its own composition
and does not install this package. The game uses DOSBox's built-in DOS
shell. The DOS-1 FreeDOS boot fixture has its own recipe and is outside this
package. Supply the game media separately under the terms of that media.

## Licences and source

DOSBox 0.74-3 carries the GPL version 2 text in `COPYING`, with a version
2 or later grant in `src/dosbox.cpp`, `src/gui/sdlmain.cpp` and
`src/shell/shell.cpp`. Its compiled MAME sound cores
`src/hardware/mame/saa1099.cpp` and `sn76496.cpp` carry BSD-3-Clause
notices. The archive also carries GPL version 3 or later GUI toolkit
source in `src/libs/gui_tk/`. The port's link retains no toolkit code.
The package records GPL version 3 for the combined executable
because the linked ABSD C kit, POSIX adapter and runtime contain Apache-2.0
code. Preserve the component notices when conveying the combination.
[Apache Software Foundation on GPL compatibility](https://apache.org/licenses/GPL-compatibility.html).

The package includes the SDL 1.2.15 archive and its LGPL version 2.1 or
later notice. ABSD compiles against those headers and supplies SDL symbols
through `compat/dosbox/host/sdl_absd.cpp`, its own statically linked
Apache-2.0 implementation. Upstream SDL supplies headers only. GPLv3 is
the operative distribution obligation for the combined ABSD executable.
The recipient can modify the first-party implementation or supply an
SDL header patch to demonstrate rebuildability.

`sources/` carries the pinned DOSBox, SDL and Picolibc archives. Picolibc
1.8.12's linked members carry BSD, SunPro and the individual grants listed
in `package.toml`. The archive and `notices/Picolibc-COPYING` identify
the files and terms. This software was developed at Cygnus Support, Inc. `recipe.tar.gz` carries the ABSD patches,
shim, staging rules, compiler driver and headers used to rebuild DOSBox.
`sources/absd-runtime.tar.gz` carries the C and Rust sources of
`libabs`, startup code and the POSIX adapter from the clean C kit
producer commit, with the ABSD target, patches and build scripts.
`sources/absd-utils.tar.gz` carries the pinned Utils source used by the
runtime. These sources retain their existing licences.
`kit/`, `cxx/` and `lib/` carry the static link inputs, including the
ABSD runtime and C startup object, the Picolibc archives, the ABSD POSIX
adapter, and the LLVM C++ runtime and Clang builtins. LLVM components carry
Apache-2.0 with the LLVM exception. The C kit also embeds
Rust `core`, `alloc` and `compiler_builtins` under their upstream terms
and RustCrypto `sha2` under MIT or Apache-2.0. The ABSD startup object
comes from `c/libabs/crt0.c`. `link.map` identifies
the linked members and `link.toolchain` records the toolchain.

## Build and install

Use the game profile of `build-dosbox.sh`, then run
`python3 -I scripts/dos-package.py build --help` for the required input
paths, including the pinned Utils checkout or source snapshot. Package
assembly expects a fresh output directory. Check the
completed package with `python3 -I scripts/dos-package.py check PACKAGE`.
The `install PACKAGE NEW_DIRECTORY` action stages the validated
`bin/dosbox` for an explicit application import.

From the extracted package, run `./rebuild.sh NEW_WORK_DIRECTORY` with
Clang 18, LLD 17, GNU make, binutils, patch, Python 3 and standard shell
utilities. For a recipient modification, pass an SDL header patch as the
second argument. Its paths are relative to the staged SDL include directory
after stripping one path component. The rebuilt ABSD ELF is
`NEW_WORK_DIRECTORY/out/dosbox`.

Run `./rebuild.sh --runtime NEW_WORK_DIRECTORY` to build the ABSD C kit
and POSIX adapter from the shipped source before building DOSBox. The
runtime build needs x86-64 Rust 1.95.0 with rust-src, the locked Cargo
cache, LLVM tools 18, Git and the host inputs checked by the shipped
`scripts/verify-inputs.sh`. The recipe builds the pinned Picolibc archive
using the Meson and Ninja versions in `c/picolibc/PIN`. Set
`ABSD_PICOLIBC_PREFIX` to reuse a Picolibc installation whose full archives
match those pins.

Release qualification must bind the final ELF and all correspondence
materials, including the exact LLVM and Rust component sources, elected
licences and aggregate notices for the complete link closure.
