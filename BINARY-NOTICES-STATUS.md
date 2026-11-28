
# ABSD Developer Preview 3 notice status

The Developer Preview 3 operator kit contains the operator ISO, the
enrollment ISO, the credential-free blank disk, the quickstart guide and
the host helper scripts, built from the source tuple in `MANIFEST.toml`.
This file is a pointer. It is not the notice set.

The licence notices and corresponding source for those bytes are
separate files in the same download, listed with their digests in
`SHA256SUMS.source`:

- `absd-preview-3-source.tar.gz`, the source archive;
- `absd-preview-3-boot-sources.tar`, the boot loader and font sources
  for both ISOs;
- `absd-preview-3-worker-cargo-notices.tar`, for the Rust crates in the
  boot workers;
- `absd-preview-3-stock-rust-notices.tar`, for the Rust commands on the
  disk;
- `absd-preview-3-stock-c-notices.tar`, for the C commands on the disk;
- `absd-preview-3-stock-core-notices.tar`, for the core commands on the
  disk.

`SHA256SUMS.source` is the complete list; where it names further files,
such as Rust standard-library source archives, they belong to the same
set. Check them with `sha256sum -c --strict SHA256SUMS.source` in the
download directory.

The guest C compiler and the host SDK are outside the operator kit.
