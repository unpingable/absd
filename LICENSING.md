# Licensing

ABSD's own source (the kernel, the platform, the utilities in `absd-utils`
and the tools and tests written for them) is licensed under the **Apache
License, Version 2.0**. The text is in `LICENSE`, and in
`LICENSES/Apache-2.0.txt` in the kernel and platform components.

`absd-utils` is first-party ABSD source under that licence, by the
project owner's decision of 2026-10-10 that first-party ABSD source is
Apache-2.0. Its directory here carries no licence file of its own. It has
no dependencies, and its files were written for ABSD.

Not everything in this tree is ABSD's own:

- Third-party files carried in the tree keep their own licences. They are
  listed in `THIRD-PARTY.md`, which is generated from the `provenance.toml`
  record in the kernel and platform components (the per-file record of what
  applies to what); licence texts are in each of those components'
  `LICENSES/` directory or beside the files.
- Libraries downloaded at build time keep theirs. The kernel and platform
  components list them per built image under `provenance/inventory/`.
- The licence notices and corresponding source for the bytes of the binary
  kit are separate downloads of the release, listed with their digests in
  its checksum files. `BINARY-NOTICES-STATUS.md` names them.

The guest C toolchain carries its LLVM, Picolibc, Rust and crate
notices under `/share/absd-clang/notices/`. The release includes their
corresponding sources and the [native toolchain build route](README.md#build-the-guest-c-toolchain-from-extracted-sources).

The boot images the build produces also contain GRUB (GPL-3.0-or-later) and a
font from the host's GRUB package. The source tree does not carry them; a
built image does, and redistributing an image carries GRUB's obligations.

Files written for ABSD carry no licence header and no copyright line yet;
`provenance.toml` and `REUSE.toml` in the kernel and platform components are
the record. ABSD was written largely by AI coding agents directed by one
developer. What copyright subsists in such code is an open legal question,
and the licence grant does not settle it.
