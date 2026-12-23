# #194 Stage 1 randomness inventory (revision 2)

This is the source inventory at kernel `54a0a9efa0c1f8d7711d3307a255adc17bb4619a`
(K) and platform `c8df1ee5cb27ada86cf8aab36eeeef3a80d4ea94` (P).
It incorporates the independent design review's finding 5. Lock presence
establishes a resolved dependency edge. Source cfg, the build entry point,
and actual call sites determine when that edge is live on ABSD. Emitted
instructions and feature unification in each final ELF still need qualification.

The census covers pinned package versions. The optional private integration
workloads and their source revisions are outside this snapshot.

## Lock census

All tracked platform lockfiles are included, including compatibility, native
app, host tools and vendor locks. Each parent listed has a direct getrandom
edge. `—` means the lockfile has no package named `getrandom`. The kernel
root and `tests/fixtures/wait-readable/Cargo.lock` also have no getrandom.

| Lockfile | Exact getrandom versions and direct parents |
| --- | --- |
| `Cargo.lock` | `0.2.17` ← `absd-std-probe 0.1.0` |
| `c/absd-c/Cargo.lock` | — |
| `fixtures/nightshift-pipeline/tools/request-builder/Cargo.lock` | `0.2.17` ← `rand_core 0.6.4`<br>`0.4.3` ← `tempfile 3.27.0`, `uuid 1.24.0` |
| `integration/Cargo.lock` | `0.2.17` ← `absd-integration-probe 0.1.0`, `rand_core 0.6.4`<br>`0.3.4` ← `rand_core 0.9.5`, `tempfile 3.27.0`<br>`0.4.3` ← `uuid 1.26.1` |
| `pins/ag-absd.Cargo.lock` | `0.2.17` ← `ag-app 0.1.0`, `ring 0.17.14`<br>`0.3.4` ← `rand_core 0.9.5`, `tempfile 3.27.0`<br>`0.4.2` ← `uuid 1.23.1` |
| `pins/compat/b3sum-1.8.7.Cargo.lock` | `0.4.3` ← `tempfile 3.27.0` |
| `pins/compat/fd-find-10.5.0.Cargo.lock` | `0.4.2` ← `tempfile 3.27.0` |
| `pins/compat/hexyl-0.17.0.Cargo.lock` | — |
| `pins/compat/jaq-3.1.1.Cargo.lock` | `0.2.16` ← `redox_users 0.5.2`<br>`0.3.3` ← `tempfile 3.20.0` |
| `pins/compat/jsonxf-1.1.1.Cargo.lock` | — |
| `pins/compat/ripgrep-15.2.0.Cargo.lock` | `0.4.3` ← `jobserver 0.1.35` |
| `pins/compat/sd-1.0.0.Cargo.lock` | `0.2.10` ← `rand_core 0.6.4` |
| `pins/compat/uu_base64-0.12.0.Cargo.lock` | `0.4.3` ← `codspeed 5.0.1`, `tempfile 3.27.0` |
| `pins/compat/uu_basename-0.12.0.Cargo.lock` | — |
| `pins/compat/uu_cat-0.12.0.Cargo.lock` | `0.4.3` ← `codspeed 5.0.1`, `tempfile 3.27.0` |
| `pins/compat/uu_cut-0.12.0.Cargo.lock` | `0.4.3` ← `codspeed 5.0.1`, `tempfile 3.27.0` |
| `pins/compat/uu_fold-0.12.0.Cargo.lock` | `0.4.3` ← `codspeed 5.0.1`, `tempfile 3.27.0` |
| `pins/compat/uu_head-0.12.0.Cargo.lock` | — |
| `pins/compat/uu_nl-0.12.0.Cargo.lock` | `0.4.3` ← `codspeed 5.0.1`, `tempfile 3.27.0` |
| `pins/compat/uu_seq-0.12.0.Cargo.lock` | `0.4.3` ← `codspeed 5.0.1`, `tempfile 3.27.0` |
| `pins/compat/uu_sort-0.12.0.Cargo.lock` | `0.4.3` ← `codspeed 5.0.1`, `rand 0.10.2`, `tempfile 3.27.0` |
| `pins/compat/uu_uniq-0.12.0.Cargo.lock` | `0.4.3` ← `codspeed 5.0.1`, `tempfile 3.27.0` |
| `pins/compat/uu_wc-0.12.0.Cargo.lock` | `0.4.3` ← `codspeed 5.0.1`, `tempfile 3.27.0` |
| `pins/compat/xsv-0.13.0.Cargo.lock` | — |
| `pins/library.Cargo.lock` | — |
| `pins/native-app/pulldown-cmark-0.13.4.Cargo.lock` | — |
| `pins/nightshift-absd.Cargo.lock` | `0.2.17` ← `rand_core 0.6.4`<br>`0.4.3` ← `tempfile 3.27.0`, `uuid 1.24.0` |
| `pins/nq-absd.Cargo.lock` | `0.2.17` ← `rand_core 0.6.4`<br>`0.3.4` ← `rand_core 0.9.5`, `tempfile 3.27.0`<br>`0.4.2` ← `uuid 1.23.1` |
| `pins/pulse-absd.Cargo.lock` | `0.2.17` ← `rand_core 0.6.4`<br>`0.3.4` ← `rand_core 0.9.5`, `tempfile 3.27.0` |
| `pins/pulse-observe-absd.Cargo.lock` | `0.2.17` ← `rand_core 0.6.4`<br>`0.3.4` ← `rand_core 0.9.5`, `tempfile 3.27.0` |
| `quic/Cargo.lock` | `0.2.17` ← `absd-native-tls-fixture 0.1.0`, `ring 0.17.14`<br>`0.4.3` ← `absd-native-quic-fixture 0.1.0`, `quinn-proto 0.11.19`, `rand 0.10.3` |
| `scripts/fixtures/backpressure-witness/Cargo.lock` | — |
| `sh/Cargo.lock` | — |
| `ssh/Cargo.lock` | `0.4.3` ← `absd-ssh-keys 0.1.0`, `absd-sshd 0.1.0`, `sunset 0.6.0` |
| `ssh/terminal/Cargo.lock` | — |
| `tests/Cargo.lock` | — |
| `tls/Cargo.lock` | `0.2.17` ← `absd-native-tls-fixture 0.1.0`, `ring 0.17.14` |
| `tools/nightshift-fixture/Cargo.lock` | `0.2.17` ← `rand_core 0.6.4`<br>`0.4.3` ← `tempfile 3.27.0`, `uuid 1.26.1` |
| `tools/pulse-frame-pressure-reference/Cargo.lock` | `0.2.17` ← `rand_core 0.6.4` |
| `tools/pulse-support-reference/Cargo.lock` | `0.2.17` ← `rand_core 0.6.4` |
| `vendor/tempfile/Cargo.lock` | `0.4.1` ← `tempfile 3.27.0` |

`getrandom` here has three 0.x API families, 0.2, 0.3 and 0.4. A new
patch release in any of these families needs review because the selected
backend, ABI, and transitive feature set can change. The following distinctions
matter when reading the locks:

- `pins/compat/` covers the compatibility census, including expected ABSD
  build failures in `compat/programs.tsv`. The `jaq` Redox dependency and
  `ripgrep` jobserver edge carry platform-specific configurations. The existing
  `sd`, `jaq` and `xsv` ABSD results are expected build failures. The
  separate `rdrand` package in the `xsv` lock comes from
  `rand 0.4.6/Cargo.toml` under `cfg(target_env = "sgx")`.
- The `tools/` and `fixtures/nightshift-pipeline/tools/` locks cover host
  tools. `vendor/tempfile/Cargo.lock` is the standalone vendor lock. Its
  getrandom 0.4.1 does not determine the version that a parent workspace
  resolves for the vendored crate.

## Backend selection and instruction sites

| Route | Pinned source and behavior |
| --- | --- |
| Kernel x86-64 | K `src/arch/x86_64/syscall_platform.rs:3–19` checks CPUID and carry, ten attempts, then `None`. Boot identity and survey call it. K `src/arch/aarch64/syscall_platform.rs:1–3` returns `None`. |
| Kernel-repo userspace | K `user/src/random.rs:10–44,50–98,107–119` checks CPUID and carry, ten attempts per word, rejects stuck values and refuses repeated or exhausted history (64 pairs). Linux L2 and the FreeBSD supervisor share this route. D11 governs migration. |
| Runtime | P `runtime/src/lib.rs:285–291` and `runtime/src/random.rs:24–60` share the P `vendor/getrandom-rdrand/backends/rdrand.rs` implementation adapted from the 0.4.3 archive. The backend checks CPU support, refuses AMD families below 17h, runs an eight-word repeat check, tests the intrinsic's carry result, and permits ten attempts per word. The source comment at the retry constant records the Intel recommendation. Failure includes a short fill. Empty fills do not need the source. |
| getrandom 0.2.17 | P `Cargo.toml:287`, `tls/Cargo.toml:46`, `ag/Cargo.toml:70`, and `integration/Cargo.toml:33` enable the RDRAND feature. Upstream `src/lib.rs` selects RDRAND ahead of custom for this target. `src/rdrand.rs` tests carry and retries ten times per word. Family 0.2 custom uses the `custom` feature and `register_custom_getrandom!` / `__getrandom_custom`. Merely adding the feature while retaining the RDRAND selector does not switch ABSD to custom. |
| getrandom 0.3 and 0.4 | P `.cargo/config.toml`, `scripts/inputs.sh:318–360`, `scripts/build-ports.sh:175`, and `scripts/build-compat.sh:37` select `getrandom_backend="rdrand"` where used. Registry `getrandom` 0.3.3, 0.3.4, 0.4.2 and 0.4.3 contain carry-checked, ten-attempt RDRAND backends. P `scripts/build-native-quic-fixture.py:97` instead selects `custom` for QUIC, whose 0.4 custom function refuses. Checked 0.3.4, 0.4.2 and 0.4.3 `src/backends/custom.rs` all import `__getrandom_v03_custom` under the Rust ABI with their own version's `Result<(), Error>`. Mixed graphs need an explicit compatibility argument or version-owned shims. A matching symbol spelling alone is insufficient. |
| FS formatting | P `runtime/src/storage.rs:367–377,454–456` invokes the intrinsic directly, at most 64 attempts with carry and nonzero checks, no CPUID gate. The worker exits 104 on exhausted draws. |
| SQLite and AG writer | P `sqlite/src/vfs.rs:233–241` and `integration/src/bin/ag_sqlite.rs:116–122` check carry by looping until success, without a CPUID gate or retry bound. |
| C kit | P `c/libabs/clock.c:54–64` uses the carry-reporting builtin, no CPUID gate, up to 101 attempts per word and 256 output bytes per call. It returns EIO on exhaustion. P `scripts/build-c-kit.sh:95` enables the instruction for this translation unit. |

The first-party source search found these hardware instruction sites and
the test-only facade at `tests/fixtures/rdrand_arch.rs`. RDSEED had no
first-party instruction site. CPU survey output, CPUID flag reads, docs
and build flags are tracked separately from actual instructions. The
recorded sources include no kernel generator, virtio entropy driver,
persisted generator seed, or VM Generation ID input. Scope remains the
temporary RDRAND source under the Stage 1 brief.

## Consumers

| Consumer and call site | Data flow and refusal at base |
| --- | --- |
| Kernel boot identity and survey | K `src/syscalls.rs:3155–3186` draws two words for a lazy per-boot identity and refuses the call if unavailable. K `src/survey.rs:121,177–182` performs a diagnostic draw. K `src/sched.rs:1005,1226`, `src/sched_staged.rs:671`, `src/syscalls.rs:1719,1763,1824`, `src/syscalls/fsd_escrow.rs:673`, and `src/syscalls/observation.rs:58` have zero-identity fallback paths documented by #194. |
| Personality `AT_RANDOM` and FreeBSD `getrandom` | K `user/src/bin/linux_l2.rs:646–683` and `linux_l2_musl.rs:283–294` pass the acquired bytes to K `user/src/linux_stack.rs:81–82,120`. K `user/src/freebsd.rs:664–674` maps a supervisor request failure to ENOSYS. Checked hardware and history refusal occur in `ChildRandom`. |
| Rust std and HashMap | P `patches/rust-1.95.0-absd-std.patch:2499–2524` calls the runtime hook for infallible std `fill_bytes`, and the process aborts if that hook returns an error (#176). HashMap keys select the separate unsupported-target seeded hash path. The probe at P `src/main.rs:37–41` exercises the std fill. |
| Kernel-facing netstack and app protocol seeds | P `netstack/src/secret.rs:44–69` draws TCP ISN keys and IPv4 ID via the runtime. P `net/src/lib.rs:279–289,455–457,1030–1055,1135`, `net/src/dhcp.rs:654` seed smoltcp. P `net/src/echo.rs:311–315`, `ipv6/dad.rs:597–606`, `ipv6/dad/echo.rs:319–328`, `sntp.rs:172`, `sntp/poller.rs:60`, and `dns.rs:505–512` consume caller entropy for IDs, delays, and nonces. P `src/bin/dns_client.rs:53` and `tcp_client.rs:85` supply getrandom 0.2. The stack or operation refuses on error. |
| Linux-independent TLS and HTTPS | P `patches/ring-absd-tls-fixture-rng.patch` makes ABSD select ring's custom-or-RDRAND system RNG path through getrandom 0.2. P `tls/src/engine.rs:352` constructs `SystemRandom`; `https_document.rs:381` and `https_fetch.rs:161` request direct bytes for a document nonce and staging name. The TLS operation reports entropy failure. |
| QUIC | P `quic/src/entropy.rs:39–60` acquires endpoint, CID, reset and Initial material from ring `SystemRandom` (0.2). P `quic/src/engine.rs:251–258` installs the explicit seed and CID factory. P `quic/src/entropy.rs:73–83` creates `SeededIds(StdRng::from_seed(seed))` and fills CIDs deterministically from that state. Its `fill_bytes` is a PRNG call. The separately linked 0.4 route is a distinct guard at `entropy.rs:18–31` that counts and refuses unexpected ambient draws. |
| SSH host key and startup gate | P `ssh/src/fsd_server.rs:90–110` draws the first host-key seed with getrandom 0.4 before persisting it and can return an error. P `ssh/src/absd.rs:150–163,1881–1882` makes two draws to gate startup. P `ssh/keys/src/lib.rs:67–89` has a separate key-file creator excluded from the ABSD path. |
| SSH KEX, padding and ML-KEM | Sunset `src/random.rs:9,13` has two adapters over the same 0.4 source. `src/kex.rs:316,1059,1105` and `src/encrypt.rs:311` propagate error through `fill_random`. `KexCurve25519::new` at `src/kex.rs:980–985` feeds `UnwrapErr(SysRng)` to X25519 and can panic before its own `Result` reaches the caller. The hybrid constructor also calls that X25519 constructor. `src/sign.rs:365,378,391` calls the same adapter from key-generation branches; the active SSH service loads its seed via the file server. |
| SSH appnet, incarnation, time and recovery | P `ssh/src/conn.rs:557–559,588–590,1440–1441,1518–1519,1963–1972`, `ssh/src/appnet_session.rs:316–317,525,860,882,903`, `ssh/src/time_owner.rs:15` use 0.4 for incarnations, recovery codes, appnet ports/DNS and time nonce. P `ssh/src/absd.rs:2039` discards a fill error while computing the initial port cursor. P `src/sh_host.rs:894–897` separately uses 0.2 for its own recovery code and can return `None`. |
| Filesystem format identity and direct AG writer nonce | The runtime storage call sites above draw a format identity and `ag_sqlite.rs:116–122` draws a process nonce. The format failure exits its worker. The direct AG instruction loop cannot report a failed draw. |
| SQLite seeded PRNG | P `sqlite/src/vfs.rs:233–241,664–677` installs `xRandomness`. Bundled `libsqlite3-sys 0.34.0/sqlite3/sqlite3.c:34322–34369` (3.49.2), `0.30.1/sqlite3/sqlite3.c:33962–34009` (3.46.0) and the native C 3.54.0 amalgamation's `sqlite3_randomness` ignore `sqlite3OsRandomness`'s byte count when seeding SQLite's own PRNG. A callback return of zero bytes cannot convey a request error through this path. The void API handles a zero-length request by marking its seed invalid for the next call. |
| C names and compiler seeds | P `c/posix/temp.c:7,25` uses kit `getentropy` for `mkdtemp`. P `cxx/patches/llvm/0004-support-absd-os-layer.patch:143–147,177–179` takes the kit path, with LLVM's local fallback still present. |
| Host-only or deterministic | P `scripts/local-console-enroll.py:11–17` uses host Python secrets, and only a hash enters the image. The operator makes user SSH keys externally. Fixture generators such as K `user/src/test_init/fuzz.rs:29,195` and P `tests/fixtures/rdrand_arch.rs` are test inputs. |

## Stage boundary and verification target

A backend-only switch would leave AG/UUID/Sunset panic paths, tempfile's
ABSD seed bypass, and SQLite's discarded callback error. A valid stage
must propagate refusal before the consuming effect. For SQLite, that
requires an explicit policy at initialization and at every supported PRNG
reset, including proof that a failed draw cannot seed later output. Preserve
end-to-end failure evidence at the operation boundary as well as at the
entropy provider. An error returned by the backend does not by itself
establish whether the caller safely stopped.

Q15 requires (1) an exact version/lock and route inventory check across the
tracked and staged build inputs, (2) a source check for added instruction
paths and build overrides, and (3) an instruction/marker scan over emitted
artifacts for every admitted profile, including release-linked native C
ports. The artifact allowlist needs the actual provider symbol and any
explicit D11/kernel exceptions, with failure on missing artifacts,
unreadable disassembly, or a second provider. Controls include adding a
new version in a known family, adding a new family, inserting a raw
instruction in a new consumer, inserting it in an allowed provider file
at a second site, and including a test marker in a production artifact.
These are qualification obligations pending an implementation. No new
test or scanner PASS is claimed here.

## Round 2 implementation disposition

This inventory describes the original pins and base routes. The stage 1
candidate switches the three pinned getrandom families to version-owned
adapters selected for ABSD by the existing staged Rust compiler wrapper.
The adapters call a common C ABI with a raw writable buffer and integer
status. Each original crate builds its own `Error`. The exact QUIC 0.4.3
exception continues to call its typed refusing Rust hook, while ring 0.2
takes the checked runtime path. The kernel hardware route and D11 draws
retain their local checked and bounded source.

The runtime source does up to ten attempts per hardware word. Its first
nonempty request may also need eight sanity-check words with the same
bound. Failed or partial output is invalid. The Rust and native C SQLite
VFS callbacks terminate on any incomplete PRNG seed before SQLite can
return randomness, including after a reset. SSH obtains its port cursor
seed before readiness and reports entropy refusal on failure. ABSD
tempfile seeds its name generator before it creates a candidate and
returns an I/O error on failure. The native LLVM helper fails stop if its
C-kit entropy request fails. AG's direct SQLite writer and the file format
worker use the same runtime provider. Fail-stop caller migrations and
their effect ordering are recorded in FOLLOWUPS.md.

## Served worker split (stage 1, Q15)

All three workspace locks select the same registry getrandom 0.4.3.
The direct parents in `pins/entropy-getrandom.tsv` include optional packages.
A lock edge alone does not establish a draw in a selected image.

* `served-core` calls the fallible adapter for appnet DNS IDs and ports.
  A failed draw refuses the query. Both worker selections depend on this
  crate, including the configuration without a network interface.
* `served` also supplies SNTP entropy and gates remote service startup
  and the appnet seed on successful draws. The SSH selection adds
  `absd-sshd`, its keys crate and Sunset. The neutral selection omits
  that optional dependency. It still uses the shared worker and core.
* `ssh` adds the same core edge alongside connection incarnation,
  recovery code, key-generation and protocol draws. Incarnation failure
  refuses the connection. Recovery code failure makes recovery unavailable.
  The host key file creator has a separate host-only path.

On ABSD the staged selector converts the runtime status to the crate's
own error. The linked provider here remains the checked stage 1 backend.
These changes do not qualify the stage 2 kernel generator or grant a
personality exception to native programs.
