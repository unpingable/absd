# Awk and Rust port notices

One True Awk 20260426 ships with its [full copyright notice, permission
and disclaimer](awk-20260426/LICENSE) and the upstream [FIXES](awk-20260426/FIXES)
file. The installed notice is at `/share/ports/awk.LICENSE`. These files
are exact copies from the pinned source archive. No endorsement is implied.

## Rust crates with separately supplied license files

These four crate archives omit license files. The table links to the
original texts at the commits corresponding to the packaged sources.
The two SIMD crates share one upstream license file.

| Crate | Version | Original license files | Files matched to source |
| --- | --- | --- | --- |
| base64-simd | 0.8.0 | [LICENSE](upstream/Nugine/simd/d74c030d9dc4f3cae02146d1f497ff62726ef09a/LICENSE) | 13 |
| fluent-langneg | 0.13.1 | [LICENSE-MIT](upstream/projectfluent/fluent-langneg-rs/7fdc590466ea63ca2367ac10fb1b881fe561f1a8/LICENSE-MIT), [LICENSE-APACHE](upstream/projectfluent/fluent-langneg-rs/7fdc590466ea63ca2367ac10fb1b881fe561f1a8/LICENSE-APACHE) | 7 |
| intl_pluralrules | 7.0.2 | [LICENSE-MIT](upstream/zbraniecki/pluralrules/d0715d5b7cca72e228d6e6c4de154bd30dfdd06a/intl_pluralrules/LICENSE-MIT), [LICENSE-APACHE](upstream/zbraniecki/pluralrules/d0715d5b7cca72e228d6e6c4de154bd30dfdd06a/intl_pluralrules/LICENSE-APACHE) | 6 |
| vsimd | 0.8.0 | [LICENSE](upstream/Nugine/simd/d74c030d9dc4f3cae02146d1f497ff62726ef09a/LICENSE) | 24 |

[Provenance and SHA-256 digests](PROVENANCE.json) identify the exact
archives, source repositories, commits, package directories, source files
and license paths. Each original manifest (`Cargo.toml.orig`) matched its
upstream `Cargo.toml`. The comparison also covered every packaged Rust
source file and other upstream content in the archives. It did not require
the normalized Cargo manifests, Cargo VCS metadata or the generated
fluent-langneg lockfile to be present upstream. Their digests are recorded
separately. The checks apply only to the listed archive identities.

Keep this directory together with the component notices. Other packages,
versions and builds need their own records.
