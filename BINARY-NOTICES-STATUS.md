
# ABSD Developer Preview 4 notice status

The Developer Preview 4 operator kit contains the operator ISO, the
enrollment ISO, the credential-free blank disk, the quickstart guide and
the host helper scripts, built from the source tuple in `MANIFEST.toml`.
The disk includes the guest C toolchain and its licence texts.

The licence notices and corresponding source for those bytes are
separate files in the same download, listed with their digests in
`SHA256SUMS.source`:

- `absd-preview-4-source.tar.gz`, the source archive;
- `absd-preview-4-boot-sources.tar`, the boot loader and font sources
  for both ISOs;
- `absd-preview-4-worker-cargo-notices.tar`, for the Rust crates in the
  boot workers;
- `absd-preview-4-stock-rust-notices.tar`, for the Rust commands on the
  disk;
- `absd-preview-4-stock-c-notices.tar`, for the C commands on the disk;
- `absd-preview-4-stock-core-notices.tar`, for the core commands on the
  disk.

`SHA256SUMS.source` is the complete list; where it names further files,
such as Rust standard-library source archives, they belong to the same
set. Check them with `sha256sum -c --strict SHA256SUMS.source` in the
download directory.

The guest toolchain's notices are installed under
`/share/absd-clang/notices/`, with `/share/absd-clang/NOTICE` and
the required acknowledgements in the kit manifest. The release
distributes the corresponding LLVM, Picolibc and compiler-rt sources,
the Rust source and crate archives used by the toolchain, and the two
Platform trees named in the assembled source manifest. The source
archive's README and `platform/cxx/README.md` document the build route.

## Known limitations

The compiler tools used `libabs.a` and the POSIX adapter `libabsd-posix.a`
copied as built at Platform `0258024f`. These archives were not rebuilt
for the shipped tools. The Picolibc table corresponds to sources by
member name. Byte-level provenance for those members and independent
reconstruction of every compiler binary remain unverified.
