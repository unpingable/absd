# Third-party material in this source tree

Generated from each component's `provenance.toml`, which is the record to
correct. It lists files carried in this tree. Libraries fetched at build time
are listed per image in each component's `provenance/inventory/`.

## `kernel/`

| Path | Class | Licence | Upstream licence | Upstream |
|---|---|---|---|---|
| `kernel/Cargo.lock` | generated | Apache-2.0 |  |  |
| `kernel/provenance/inventory/**`<br>`kernel/provenance/baseline/**` | generated | Apache-2.0 |  |  |
| `kernel/fbcon/src/font8x13.rs` | generated | Apache-2.0 | LicenseRef-font-misc-misc-public-domain | X.Org font-misc-misc 8x13-ISO8859-1 (Debian xfonts-base), printable ASCII only |
| `kernel/src/i219.rs` | adapted | BSD-3-Clause | BSD-3-Clause | Intel e1000 shared code as carried in FreeBSD sys/dev/e1000 (e1000_ich8lan.c, e1000_phy.c, if_em.c) at revision 833d39bd2e38421a14ea489a956261a0fa993fbc |
| `kernel/src/rtl8125.rs` | adapted | ISC | ISC | OpenBSD sys/dev/pci/if_rge.c v1.48 and if_rgereg.h v1.20 (both 2026/10/27, kevlo); sha256 0ad25a8b67b57d0a99bb90d1dbc515e74527a6072fca8a0b4bf7c2c0f1c3cfc3 and 199a6dff6d3be21dabcb8ed91cd3cab149ba93fa2e50e5ec0d2e865011144436 |
| `kernel/provenance/boot-font/unifont-15.1.01.NOTICE` | imported | OFL-1.1 |  | GNU Unifont 15.1.01 font/precompiled/unifont-15.1.01.bdf.gz, COPYRIGHT property; matches its PCF copyright |
| `kernel/tests/fixtures/terminal-startup.bin` | generated | Apache-2.0 |  | Synthetic role21 startup record shared with platform broker/fixtures/terminal-startup.bin; no executable or external data |
| `kernel/tests/fixtures/keyboard-startup.bin` | generated | Apache-2.0 |  | Synthetic role23/24 startup record shared with platform tests/fixtures/keyboard-startup.bin; no executable or external data |
| `kernel/tests/boot-artifacts-v1/kernel.debug`<br>`kernel/tests/boot-artifacts-v1/kernel.boot` | generated | Apache-2.0 |  | Synthetic ELF conformance vector shared identically between kernel and platform; no external code or linked libraries |
| `kernel/conformance/session-bound-v1/terminating-process-v1.bin` | generated | Apache-2.0 |  | Synthetic process observation record shared with the platform; no executable or external data |

## `platform/`

| Path | Class | Licence | Upstream licence | Upstream |
|---|---|---|---|---|
| `platform/c/vectors/startup/*.bin`<br>`platform/c/vectors/startup/*.json` | generated | Apache-2.0 |  |  |
| `platform/broker/fixtures/terminal-startup.bin`<br>`platform/broker/fixtures/terminal-startup.json` | generated | Apache-2.0 |  | Synthetic first-party startup encoding; shared with kernel tests/fixtures/terminal-startup.bin, not an executable |
| `platform/tests/fixtures/keyboard-startup.bin` | generated | Apache-2.0 |  | Synthetic role23/24 startup record shared with kernel tests/fixtures/keyboard-startup.bin; no executable or external data |
| `platform/conformance/session-bound-v1/terminating-process-v1.bin` | generated | Apache-2.0 |  | Synthetic first-party process-observation wire bytes shared with the kernel; no executable or external data |
| `platform/cports/demand/*.undef.txt`<br>`platform/cports/demand/*.residual.txt` | generated | Apache-2.0 |  |  |
| `platform/userland/expected/tee-binary` | generated | Apache-2.0 |  |  |
| `platform/userland/expected/sponge-create` | generated | Apache-2.0 |  |  |
| `platform/userland/DEMAND.tsv`<br>`platform/userland/DEMAND-SUMMARY.tsv` | generated | Apache-2.0 |  |  |
| `platform/cxx/llvm-project.LICENSE` | imported | Apache-2.0 WITH LLVM-exception |  | llvm-project 18.1.8 (cxx/PIN), LICENSE.TXT |
| `platform/cxx/patches/llvm/*.patch` | adapted | Apache-2.0 WITH LLVM-exception | Apache-2.0 WITH LLVM-exception | llvm-project 18.1.8 (cxx/PIN): libcxx/src, llvm/lib/Support, llvm/lib/TargetParser, llvm/lib/Passes, clang/lib/Frontend, lld |
| `platform/cxx/glue/llvm-support/*.inc` | adapted | Apache-2.0 WITH LLVM-exception | Apache-2.0 WITH LLVM-exception | llvm-project 18.1.8 (cxx/PIN): llvm/lib/Support/Unix/{Signals,Program,Memory,Watchdog}.inc |
| `platform/cports/demand/picolibc-1.8.12-defined.txt` | generated | Apache-2.0 | BSD-3-Clause | picolibc 1.8.12 (symbol names only, from its built archives) |
| `platform/Cargo.lock`<br>`platform/**/Cargo.lock`<br>`platform/pins/**` | generated | Apache-2.0 |  |  |
| `platform/provenance/inventory/**`<br>`platform/provenance/baseline/**` | generated | Apache-2.0 |  |  |
| `platform/provenance/boot-font/unifont-15.1.01.NOTICE` | imported | OFL-1.1 |  | GNU Unifont 15.1.01 font/precompiled/unifont-15.1.01.bdf.gz, COPYRIGHT property; matches its PCF copyright |
| `platform/provenance/kernel-notices/i219-intel-BSD-3-Clause.NOTICE` | imported | BSD-3-Clause |  | absd-kernel 101c61d82534b8c25b7295eb5a2fcd0e72cc5b3a, src/i219.rs lines 1-33 (Intel's header, from FreeBSD sys/dev/e1000 at 833d39bd2e38421a14ea489a956261a0fa993fbc) |
| `platform/provenance/linked-notices/picolibc-1.8.12/COPYING.picolibc` | imported | BSD-3-Clause |  | picolibc 1.8.12 (c/picolibc/PIN, picolibc-1.8.12.tar.xz sha256 64e8c412e1c40fa6eb1a72d2b5cdbcbfe6ceca4cbea454edbad54557ffc747fa), member picolibc-1.8.12/COPYING.picolibc (sha256 80a8d14adb2548513e9e86803bbc4b3c97423533efcea8e04fe9814996fb2974): the upstream aggregate copyright notice |
| `platform/patches/rust-1.95.0-absd-std.patch` | adapted | MIT OR Apache-2.0 | MIT OR Apache-2.0 | rust-lang/rust 1.95.0, library/ (the pinned rust-src component); ABSD std-mtime 2026-10-17 adds first-party V2 metadata-hook forwarding and whole-second modified() presentation; ABSD #230 2026-11-14 adds first-party ChildExt end-intent and exit-only reap methods and their runtime hook, preserving upstream notices and terms |
| `platform/patches/sunset-server-channel.patch` | adapted | 0BSD | 0BSD | sunset 0.6.0 (crates.io archive) |
| `platform/patches/sunset-terminal-metadata.patch` | adapted | 0BSD | 0BSD | sunset 0.6.0 (crates.io archive) |
| `platform/patches/smoltcp-0.14-absd-isn.patch` | adapted | 0BSD | 0BSD | smoltcp 0.14.0 (crates.io archive), src/socket/tcp.rs |
| `platform/patches/sunset-pubkey-signature.patch` | adapted | 0BSD | 0BSD | sunset 0.6.0 (crates.io archive) |
| `platform/patches/ring-absd.patch` | adapted | ISC | ISC | ring 0.17.14 (crates.io archive), build.rs |
| `platform/observe/served.rs` | adapted | Apache-2.0 | Apache-2.0 | constellation-monitor public cut at 81c2354 (the owner's project) |
| `platform/userland/sbase.LICENSE` | imported | MIT |  | sbase 0.1 (userland/PIN), LICENSE |
| `platform/userland/patches/*.patch` | adapted | MIT | MIT | sbase 0.1 (userland/PIN): the utility sources each patch names |
| `platform/userland/patches/ed-absd.patch` | adapted | MIT | MIT | sbase 0.1 ed.c (userland/PIN); #198 replaces fopen/truncate saves with exclusive same-directory temporary, checked writes, flush/fsync/close and replacing rename; abort cleanup retains the modified buffer. Existing signal, scratch and shell-refusal adaptations remain. |
| `platform/userland/diff/diff.c`<br>`platform/userland/diff/diff.patch` | adapted | 0BSD | 0BSD | Toybox 0.8.15 toys/pending/diff.c; tag a57b091d05ec366dcd4dd737784c03761cb6a4b1; archive SHA256 44e2bab43dfe2c171743297631ce558c6d9ed38b87a66fd751cef617574b375e (userland/diff/SOURCE.json) |
| `platform/userland/diff/LICENSE` | imported | 0BSD |  | Toybox 0.8.15 LICENSE, verbatim; archive SHA256 44e2bab43dfe2c171743297631ce558c6d9ed38b87a66fd751cef617574b375e (userland/diff/SOURCE.json) |
| `platform/userland/patch/patch.c`<br>`platform/userland/patch/patch.patch` | adapted | 0BSD | 0BSD | Toybox 0.8.15 toys/posix/patch.c; archive SHA256 44e2bab43dfe2c171743297631ce558c6d9ed38b87a66fd751cef617574b375e; member SHA256 in userland/patch/SOURCE.json |
| `platform/userland/patch/LICENSE` | imported | 0BSD |  | Toybox 0.8.15 LICENSE, verbatim; archive SHA256 44e2bab43dfe2c171743297631ce558c6d9ed38b87a66fd751cef617574b375e (userland/patch/SOURCE.json) |
| `platform/vendor/tempfile/**` | imported | MIT OR Apache-2.0 |  | tempfile 3.27.0 (crates.io archive, vcs sha1 5c8fa12e) |
| `platform/vendor/tempfile/src/file/imp/mod.rs`<br>`platform/vendor/tempfile/src/lib.rs` | imported | MIT OR Apache-2.0 |  | tempfile 3.27.0, with three ABSD lines (vendor/README.md) |
| `platform/vendor/rustc-literal-escaper/**` | imported | MIT OR Apache-2.0 |  | rust-lang/literal-escaper v0.0.5 as embedded in proc-macro2 1.0.106 (src/rustc_literal_escaper.rs, src/num.rs) |
| `platform/vendor/rustc-literal-escaper/src/lib.rs`<br>`platform/vendor/rustc-literal-escaper/Cargo.toml` | imported | MIT OR Apache-2.0 |  | as above; lib.rs gains four ABSD lines and the manifest is rewritten for the std workspace (vendor/README.md) |
| `platform/userland/hexdump/hexdump.c`<br>`platform/userland/hexdump/hexdump.patch` | adapted | 0BSD | 0BSD | Toybox 0.8.15 toys/pending/hexdump.c; archive and member SHA256 in userland/hexdump/SOURCE.json |
| `platform/userland/hexdump/LICENSE` | imported | 0BSD |  | Toybox 0.8.15 LICENSE; exact archive member SHA256 in userland/hexdump/SOURCE.json |
| `platform/man/toybox.7` | adapted | 0BSD | 0BSD | Toybox 0.8.15 LICENSE, copied in its LICENSE section |
| `platform/userland/patches/tar-absd.patch` | adapted | MIT | MIT | sbase 0.1 tar.c; archive pinned in userland/PIN |
| `platform/userland/tar-vectors/basic.ustar` | generated | Apache-2.0 |  |  |
| `platform/patches/ring-absd-tls-fixture-rng.patch` | adapted | ISC | ISC | ring 0.17.14 (tls/PIN.json), src/rand.rs |
| `platform/c/picolibc/PROVENANCE.tsv` | generated | Apache-2.0 |  |  |
| `platform/c/picolibc/NOTICES.txt`<br>`platform/c/picolibc/PROVENANCE.receipt.json` | generated | Apache-2.0 |  |  |
| `platform/vendor/conch-parser/**` | imported | MIT OR Apache-2.0 |  | conch-parser 0.1.1 crates.io archive SHA256 baf61cea7edff80a7d8a9a4c219d391664715559e9d4e7129494b45278705a41; adaptations listed in vendor/README.md |
| `platform/vendor/conch-parser/src/parse/mod.rs` | adapted | MIT OR Apache-2.0 | MIT OR Apache-2.0 | conch-parser 0.1.1 crates.io archive SHA256 baf61cea7edff80a7d8a9a4c219d391664715559e9d4e7129494b45278705a41; ABSD strict heredoc EOF/delimiter state, tab stripping, literal CR matching and unquoted line joining before delimiter comparison, described in vendor/README.md |
| `platform/vendor/conch-parser/src/lexer.rs` | adapted | MIT OR Apache-2.0 | MIT OR Apache-2.0 | conch-parser 0.1.1 crates.io archive SHA256 baf61cea7edff80a7d8a9a4c219d391664715559e9d4e7129494b45278705a41; ABSD preserves CR as a literal shell word byte, described in vendor/README.md |
| `platform/vendor/shell-glob/**` | imported | MIT OR Apache-2.0 |  | glob 0.3.3 crates.io archive SHA256 0cc23270f6e1808e30a928bdc84dea0b9b4136a8bc82338574f23baf47bbd280; source unchanged, manifest adjustments in vendor/README.md |
| `platform/patches/sqlite-3.54.0-clock.patch` | adapted | blessing | blessing | SQLite amalgamation 3.54.0 sqlite3.c unixCurrentTimeInt64; cports/programs.tsv sha256 68e913b0fe8ec6b4e5f391c594a28872884e80d6cd042a1e50c957be46b5aa4d |
| `platform/vendor/getrandom-rdrand/**`<br>`platform/runtime/src/random.rs` | adapted | MIT OR Apache-2.0 | MIT OR Apache-2.0 | rust-random/getrandom 0.4.3 crates.io archive SHA-256 300e883d756b2e4ec94e02791f39b04b522276138852cfc41d9fb7e904106099; src/backends/rdrand.rs, src/utils/lazy_bool.rs and two util.rs helpers |
| `platform/provenance/linked-notices/native-c-197/llvm/LICENSE.TXT` | imported | Apache-2.0 WITH LLVM-exception |  | llvm-project 18.1.8 (cxx/PIN), llvm/LICENSE.TXT; sha256 8d85c1057d742e597985c7d4e6320b015a9139385cff4cbae06ffc0ebe89afee |
| `platform/provenance/linked-notices/native-c-197/clang/LICENSE.TXT` | imported | Apache-2.0 WITH LLVM-exception |  | llvm-project 18.1.8 (cxx/PIN), clang/LICENSE.TXT; sha256 ebcd9bbf783a73d05c53ba4d586b8d5813dcdf3bbec50265860ccc885e606f47 |
| `platform/provenance/linked-notices/native-c-197/lld/LICENSE.TXT` | imported | Apache-2.0 WITH LLVM-exception |  | llvm-project 18.1.8 (cxx/PIN), lld/LICENSE.TXT; sha256 f7891568956e34643eb6a0db1462db30820d40d7266e2a78063f2fe233ece5a0 |
| `platform/provenance/linked-notices/native-c-197/libcxx/LICENSE.TXT` | imported | Apache-2.0 WITH LLVM-exception |  | llvm-project 18.1.8 (cxx/PIN), libcxx/LICENSE.TXT; sha256 539dd7aed86e8a4f12cbdd0e6c50c189c7d74847e4fecc64ce2c6ee3a01da38b |
| `platform/provenance/linked-notices/native-c-197/libcxxabi/LICENSE.TXT` | imported | Apache-2.0 WITH LLVM-exception |  | llvm-project 18.1.8 (cxx/PIN), libcxxabi/LICENSE.TXT; sha256 e2b35be49f7284a45b7baca8fc7b3ab7440e7902392b2528a457816b5bb2a15c |
| `platform/provenance/linked-notices/native-c-197/compiler-rt/COPYING.compiler-rt` | imported | Apache-2.0 WITH LLVM-exception |  | Ubuntu libclang-rt-18-dev 1:18.1.3-1ubuntu1, /usr/share/doc/libclang-rt-18-dev/copyright; sha256 dc2a171c75ca72818f7f4312602f27cb0e4bf6d010a86e7073a3797cb228ddff |
| `platform/tests/boot-artifacts-v1/kernel.debug`<br>`platform/tests/boot-artifacts-v1/kernel.boot` | generated | Apache-2.0 |  | Synthetic ELF conformance vector shared identically between kernel and platform; no external code or linked libraries |
| `platform/cports/pdpmake/upstream/*.c`<br>`platform/cports/pdpmake/upstream/make.h` | adapted | LicenseRef-pdpmake-public-domain-dedication | LicenseRef-pdpmake-public-domain-dedication | Standalone pdpmake frozen master archive 037c0bdd2183d3a0009b3b421a98b9ec43cbc7dedeaaefeded646d1ed26d72d7; selected nine C files and make.h in cports/pdpmake/UPSTREAM.json |
| `platform/cports/pdpmake/upstream/LICENSE`<br>`platform/LICENSES/LicenseRef-pdpmake-public-domain-dedication.txt` | imported | LicenseRef-pdpmake-public-domain-dedication |  | Exact standalone pdpmake root LICENSE from frozen archive 037c0bdd2183d3a0009b3b421a98b9ec43cbc7dedeaaefeded646d1ed26d72d7 |
