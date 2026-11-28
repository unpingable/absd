# Carried patch audit

The ABSD standard-library delta is a small carried platform patch, not a Rust
fork. It applies to exactly one content-pinned library snapshot and changes 30
files: 1,968 insertions and 47 deletions. All but 50 inserted lines are in
ABSD-named files (the PAL and `std::os::absd`); the rest route to them, select
generic upstream backends, or make the pinned offline build resolvable.

## Platform semantics

| Patched path | Classification | Reason |
| --- | --- | --- |
| `std/src/sys/pal/mod.rs` | routing | Select the ABSD PAL instead of the generic unsupported PAL. |
| `std/src/sys/pal/absd/mod.rs` | PAL | Initialize arguments, route abort to process exit 101. |
| `std/src/sys/pal/absd/os.rs` | PAL | Unix colon-separated `split_paths` preserves empty entries and encoded bytes; `temp_dir` honors TMPDIR and otherwise returns `/tmp` without granting access. Other OS operations use upstream's unsupported behavior, except three: `getcwd`/`chdir` read and set the runtime's working directory (process memory, from the startup record, else `/`; `chdir` requires an existing directory), and `getpid` is the kernel's PID. |
| `std/src/sys/stdio/mod.rs` | routing | Select handle-backed ABSD standard I/O. |
| `std/src/sys/stdio/absd.rs` | PAL | Implement bounded stdin/stdout/stderr reads and writes and translate defined ABSD failures into `ErrorKind`; no file descriptors are introduced. Stderr goes to the startup record's stderr handle when it names one, else the console. |
| `std/src/sys/process/mod.rs` | routing | Select the ABSD process backend. |
| `std/src/sys/process/absd.rs` | PAL | `std::process` two ways, forwarded to the runtime's `__absd_std_process_*`/`__absd_std_handle_*` hooks (kernel `docs/PROCESS-STARTUP.md`). **From a file** (no broker handles): the runtime reads the program (absolute, or relative with a `/`; a bare name is `InvalidInput`, no PATH) from the mounted filesystem and starts it with the kernel's `spawn_image`, passing argv, the whole environment (ours plus the `Command`'s changes), the working directory, and a read-only filesystem view; piped, null (a closed writer or a drained, discarded reader), and inherited (our own handle) stdio, `io::stdout()`/`io::stderr()`, and a pipe end this process holds (`Stdio::from(ChildStdout)` and the like: the child gets a copy with only the stream's right, read for stdin and write for output, the kernel refusing a right the end lacks; a successful spawn consumes the end, closing our copy at once, and a `Command` whose end was consumed refuses to spawn again with `InvalidInput`; a refused spawn consumes nothing); `wait`/`try_wait`/`kill` are the kernel's. **Through init's broker** (kernel `docs/BROKER.md`), unchanged: `spawn` spends one slot per request (program path exactly as given), refusals map to `ErrorKind`s (not permitted is `PermissionDenied`) and spend nothing; piped stdio is the slot's pipes; null stdin closes the writer; null or inherited stdout/stderr is drained (discarded or copied to this process's stream) while the parent waits; `output`/`wait_with_output` alternate one-tick-bounded reads of both streams; `wait`/`try_wait` read EXITED (the i64 outcome; `code()` only for non-negative statuses); environment variables, a working directory, inherited stdin, and `kill` are `Unsupported` there. Files as stdio, and pipe ends on the broker path, are `Unsupported`. |
| `std/src/sys/env/mod.rs` | routing | Select the ABSD environment and upstream's owned `Env` iterator. |
| `std/src/sys/env/absd.rs` | PAL | Read-only environment from the startup record's policy-given section (`__absd_std_environ`); empty otherwise. `set_var`/`remove_var` are `Unsupported`. |
| `std/src/sys/args/mod.rs` | routing | Reuse the generic owned `Args` iterator and select ABSD argument capture. |
| `std/src/sys/args/absd.rs` | PAL | Copy the runtime's bounded, NUL-terminated startup argument vector into ordinary `OsString` values. |
| `std/src/sys/alloc/mod.rs` | routing | Select `System` allocator hooks for ABSD. |
| `std/src/sys/alloc/absd.rs` | PAL | Forward `System` allocation to the process-local mapped allocator. |
| `std/src/sys/exit.rs` | PAL | Forward `std::process::exit` to ABSD process exit. |
| `std/src/sys/io/error/mod.rs` | generic backend | Use upstream generic error representation; ABSD does not claim Unix error numbers. |
| `std/src/sys/thread_local/mod.rs` (two hunks) | target policy | Select upstream single-thread TLS and its no-thread cleanup guard. |
| `std/src/sys/fs/mod.rs` | routing | Select the ABSD file backend and export its no-clobber rename to `std::os::absd`. |
| `std/src/os/absd/process.rs` (and one `ChildPipe::handle` accessor in `sys/process/absd.rs`) | PAL extension | `AsRawHandle` for `ChildStdin`/`ChildStdout`/`ChildStderr` (under `absd_fs_ext`): the kernel handle of a child's pipe end, still owned and closed by the std object. A single-threaded server multiplexing several children (sshd) waits on each pipe with a bound through the runtime's `read_within`/`write_within` (the kernel's timed `transfer`), which std's blocking pipe reads cannot express. No new semantics. |
| `std/src/os/mod.rs`, `std/src/os/absd/{mod,fs}.rs` | PAL extension | Unstable `absd_fs_ext`: `MetadataExt` (filesystem id, object serial, link count), `PermissionsExt::from_readonly`, and `rename_noreplace`. These name what an ABSD object has instead of imitating Unix metadata. |
| `std/src/sys/path/unix.rs` | target policy | A `/`-rooted path is absolute on ABSD, as on Unix; ABSD has no path prefixes. |
| `std/src/sys/fs/absd.rs` | PAL | The file cursor is an `AtomicU64` (not a `Cell`), so `File` is `Sync` as on every other target; NQ's CLI needs that to carry a `tempfile::PersistError` in `anyhow`. Forward `std::fs` to the runtime's storage hooks: open (read, write, append, create, create-new, truncate), positional read/write, length, `set_len`, sync, stat/fstat, read-only permission, mkdir, rmdir, unlink, rename, no-clobber rename, read_dir (a snapshot), canonicalize, and flock-shaped `lock`/`try_lock`/`unlock` without waiting. Exactly two object kinds convert (1 file, 2 directory); any other kind word is the runtime's -5 error from stat and fstat, never a file, and a read_dir entry of unknown kind (marked 0 by the runtime) stays listed with a `file_type()` that is that error and a `metadata()` that is `stat` of its path (SPEC A21). The internal V2 stat/fstat/readdir hooks carry mtime in a 48-byte record; V1 remains 40 bytes for the live C kit. `Metadata::modified` preserves whole UTC Unix seconds, returns Unsupported for unknown (0), and never reads the clock. Access/creation times, timestamp setters, owners, modes, hard links, and symlinks stay unsupported. New std with old runtime fails to link on the V2 symbols; old V1 std/C clients remain compatible with the new runtime. The runtime serves the ABSD filesystem when mounted, else the one-name `ledger` region. |
| `std/src/sys/time/mod.rs` | routing | Select the ABSD monotonic clock. |
| `std/src/sys/time/absd.rs` | PAL | `Instant` from the kernel's PIT tick counter (about 1 kHz since boot). `SystemTime::now` uses boot-local software civil Unix seconds through the runtime's fallible `__absd_std_wall_clock_seconds`. Corrections are software-only. If no usable civil value exists, only this infallible Rust PAL returns Unix epoch plus its monotonic uptime coordinate; that bootstrap coordinate is not civil time. C, date and filesystem timestamps retain their fallible unknown behavior. |
| `std/src/sys/random/{mod,absd}.rs` | target policy | std calls the runtime source-pinned getrandom 0.4.3 bridge; an error is reported before the calling process exits. The existing fallible backend and address-salted HashMap fallback retain their policies. |

The platform deliberately inherits upstream unsupported implementations for
network, environment mutation, and every other unimplemented OS surface. The
target has no Unix family, so it exposes no signal or POSIX API.
`std::thread::spawn` and TCP connect are executable matrix checks and return
`ErrorKind::Unsupported`; the same probe requires `Command` to refuse a bare
name (`InvalidInput`) and a path on a boot without a filesystem
(`NotFound`), and `current_dir` to be `/`.

## Offline-only scaffolding

| Patched path | Reason and removal condition |
| --- | --- |
| `std/Cargo.toml` | Cargo resolves dependency declarations for other targets even though ABSD cannot compile them. Several required crates are absent locally; retaining the individually available, irrelevant groups would only expand the pinned lock/cache contract. Remove this whole hunk when the Rust source and all registry inputs are fully vendored. |
| `unwind/Cargo.toml` | The irrelevant Xous-only `unwinding` crate is absent offline but is still resolved through `std`'s unwind dependency. Remove with a fully vendored source graph. |
| `sysroot/Cargo.toml` test dependency | The local cache lacks `getopts`, required by the source-tree `test` crate. `test` is not part of the ABSD build. The optional profiler dependency and feature were retained after an executable build proved they do not need pruning. |
| `proc_macro/Cargo.toml` | The snapshot asks for unavailable `rustc-literal-escaper` 0.0.7. It is redirected to the checked-in 0.0.5 source already used by the pinned compiler ecosystem. It is build-only and is not linked into ABSD programs. |
| `sysroot/Cargo.toml` default features | Select panic-abort only. This is target policy, not an emulated unwind implementation. |

The pinned library lockfile makes the offline resolution exact. During the
audit, removing `coretests`/`alloctests`, removing the optional profiler, and
adding `panic_abort` to the dummy sysroot were all proven unnecessary and
deleted from the patch. Restoring `test` failed specifically on absent
`getopts`; restoring the Xous dependency failed specifically on absent
`unwinding`.

Only one installed `rust-src` snapshot exists on this host, so there was no
nearby source snapshot against which a meaningful conflict count could be
measured. Supporting another version was intentionally not attempted.

## Carried outside the standard library

| Carried delta | Reason |
| --- | --- |
| `patches/ag-store-absd.patch` | AG's store (pinned `21c8da0`, applied to a `git archive` of that commit by `scripts/stage-ag.sh`). Adds `src/platform.rs`: on Unix it re-exports exactly `libc`, `nix`, `rustix`, and `std::os::unix::fs`, so Unix behavior is unchanged; on ABSD it maps the same names onto filesystem identity, the read-only flag, the flock-shaped lock, and `rename_noreplace`. The other hunks only change `use` lines to that module, move `libc`/`nix`/`rustix` to Unix-only dependencies, and enable `absd_fs_ext`. No store logic, schema, check, or SQL changes. |
| `patches/nightshiftd-absd.patch` | Nightshift's `nightshiftd` (pinned `e2675dd`, staged by `scripts/stage-nightshift.sh`). Adds `src/platform.rs`: on Unix it re-exports `libc` and `std::os::unix::fs`; on ABSD it supplies the few names the store uses (no-op `O_CLOEXEC`/`O_NOFOLLOW`, a single owner `0`, and a mode that reports group and other access, `0o444`/`0o666`, because every storage holder can read every file; the Maude custody-credential mode check is enabled on ABSD, so owner-private credential checks refuse instead of passing vacuously) and a start hook per program: the resolver mounts read-only and proves the kernel refuses its write; the writer mounts writable and, in tests, arms a machine stop from the step word. Other hunks change `use` lines, move `libc` to Unix-only, and enable `absd_fs_ext`. No store, schema, or SQL changes. |
| `patches/pulse-nq-load-support-absd.patch` | Pulse's `pulse-nq-load-support` (pinned `81c2354`, staged by `scripts/stage-pulse.sh`). Adds `src/platform.rs`: on Unix it re-exports `std::os::unix::fs`, names `LinuxBootClock` as the boot clock, and reads `PULSE_LOAD_SUPPORT_CONFIG` from the environment, so Unix behavior is unchanged (the crate's own tests pass on the patched tree). On ABSD the boot clock is `pulse-absd-boot:sha256:<sha256(kernel boot id)>` with milliseconds from the PIT counter; the producer and receiver roles are refused (they observe a Linux host); the resolver mounts through a read-only block handle. `AuthorityClock` and `resolve_with` become public (the injected-clock seam the host reference uses). A test-only `--cfg pulse_absd_test_config` fixes the configuration path into the image and never reads the environment. No receipt, verification, or standing logic changes. |
| `patches/pulse-absd-frame-pressure.patch`, `pins/pulse-observe-absd.Cargo.lock` | The ABSD-owned frame-pressure support family (staged by `scripts/stage-pulse-observe.sh` on top of the Pulse platform patch above). A copy patch: `crates/pulse-nq-load-support` is copied to `crates/pulse-absd-frame-pressure` (a new workspace member; the original crate is untouched) and only the family changes: schemas, family id `pulse.absd_host_frame_pressure.v1`, question/profile/threshold identities (the digests of `observe/*.v1.json`, checked at staging), signature domain, source basis `absd_kernel_frame_stats_v1`, the evidence's raw fields (frame counts instead of the load token and CPU count), the integer state derivation, and a 60 s validity. The host source becomes `platform::FrameSource` (ABSD `frame_stats`; on Unix it refuses), producer and receiver run on ABSD on the ABSD boot clock and are refused on Unix, the resolver's environment variable is `PULSE_FRAME_PRESSURE_SUPPORT_CONFIG`, and `produce_with`/`ingest_with` become public. `main.rs` adds the ABSD-only `absd-frame-pressure-cycle` role (producer then receiver in the durable worker, command on stdin, test ballast and hold). Custody, signing, receipt verification, query binding, and the standing table are Pulse's code unchanged; the crate's unit tests are adapted to the counts (6 pass), and Pulse's Linux process-boundary test is not carried (it drives `/proc`; the native matrix is this family's process boundary). |
| `patches/ag-loopctl-absd.patch` | AG's `ag-app` (pinned `21c8da0`, staged with `patches/ag-store-absd.patch` by `scripts/stage-ag-loopctl.sh`, which refuses a hunk outside `crates/ag-app/src/`). Adds `src/platform.rs`: on Unix it re-exports exactly `libc`, `nix`, and `std::os::unix::fs`, and `grants_execution` is the old `mode & 0o111` test, so Unix behavior is unchanged; on ABSD the same names map to filesystem identity (filesystem id, object serial, link count), a mode of `0o444`/`0o666` (Nightshift's convention: owner-private checks refuse), a non-waiting flock-shaped lock, and a start hook that mounts the filesystem with the worker's storage handle. `lib.rs` leaves every module but the governed loop, its process ports, and intervention ingress (what `ag-loopctl` links) out of non-Unix builds; other hunks change `use` lines, route `governed_ports`'s execute-bit check through `grants_execution`, and call the start hook first in `ag-loopctl`'s `main`. **Semantic seam:** ABSD has no execute permission and executes no file; a command path is a name init's broker policy maps to a catalog program, so on ABSD `grants_execution` is true and what remains of AG's command check is its exact path and the digest of the bytes there. The native matrix proves those bytes equal the catalog image init starts. The ABSD `now_unix_ms` CLI helper reads one fallible civil sample and refuses unknown/stale time before dated operations; Unix keeps SystemTime. No governed-loop, store schema or manifest changes. |
| `ag/Cargo.toml`, `pins/ag-absd.Cargo.lock` | The consumer workspace that builds `ag-app`'s `ag-loopctl` for ABSD without editing AG's manifests: `ag-effect`, `libc`, `nix`, `rustix`, and `tracing-subscriber` Unix-only; the ABSD runtime, SQLite VFS, and `getrandom 0.2`'s RDRAND feature on ABSD. Every registry version is one AG's lock pins (checked at staging). |
| `patches/ring-absd.patch` | ring 0.17.14 exactly as AG's lock pins it (the registry archive, checked against the lock checksum at staging), one hunk in `build.rs`: ABSD x86_64 selects the pregenerated ELF assembly, as Linux does (static ELF64, System V calling convention). Without it ring's Rust code links against assembly its build never produced. `ag-loopctl`'s init and record-proposal never call ring; it links because issuance signing lives in the same module. |
| `vendor/tempfile` | tempfile 3.27.0 unmodified except one `cfg_attr` routing ABSD to the new `src/file/imp/absd.rs` (exclusive create, `rename_noreplace` persistence, serial-based reopen check) and the `absd_fs_ext` gate. |
| `sqlite/include/*.h` | Freestanding declarations for the libc symbols the SQLite amalgamation links, all defined in `sqlite/src/libc.rs` (heap, string, `qsort`, `log`, `fabs`) or `absd-runtime` (`mem*`). |
| `patches/sqlite-3.54.0-clock.patch` | The separate C-port SQLite 3.54.0 Unix VFS: initialize its timeval and return `SQLITE_ERROR` when the kit's fallible `gettimeofday` refuses, before using its fields (CPA-030). `cports/build/sqlite.mk` applies the patch only to an output copy, shared by `sqlite3` and `speedtest1`; staged upstream and the Linux build are unchanged. This does not change the Rust SQLite VFS. |
| `patches/nq-absd.patch` | NQ-NG (pinned `8057441`, staged by `scripts/stage-nq.sh`). Touches no input of the `nq-profiles` profile digest (no manifest, lockfile, toolchain file, nq-profiles or nq-protocol source); staging refuses a patch that would. Adds `nq-core/src/platform.rs`: on Unix it re-exports exactly `libc`, `nix`, `std::os::unix::{fs, process, net}`, and `std::os::fd`; on ABSD the same names map to filesystem identity (filesystem id, object serial), type and read-only permission as a mode, owner 0, no timestamps (0), and the flock-shaped lock, while descriptor, signal, socket, memfd, and account operations fail with `ENOSYS`. Adds `nq-store/src/platform.rs` (identity and `OsStr` bytes) and `nq-helper-sandbox/src/absd.rs` (every helper-boundary function refuses; its data types stay shared because admissions carry them). Other hunks change `use` lines, gate the sandbox's Linux functions with `cfg(unix)`, leave `nqd`'s `api`/`daemon` modules out of ABSD builds, run `nq` on Tokio's current-thread runtime on ABSD, and add its read-only mount at start. ABSD CLI admission refuses commands that can manufacture current dates while civil time is unknown or stale, preserving retained diagnostic qualify/inspect/export and profile/protocol reads. Live and historical CannotEvaluate visibility age checks reject negative ages as outside reliance; stored verdicts and schemas are unchanged. This does not qualify writable NQ or a long-running daemon. |
| `nq/Cargo.toml`, `pins/nq-absd.Cargo.lock` | The consumer workspace that builds `nq-app` for ABSD without editing NQ's hashed manifests: Tokio `rt`/`macros`/`sync`/`time` instead of `full`, Unix-only `nix` and `tracing-subscriber`, debug assertions kept on in release. Every registry version is one NQ's lock pins. |
| `vendor/nix-absd` | nix 0.29.0 is `#![cfg(unix)]`, so it is empty on ABSD; the configured-away crate still receives a `std` prelude that the restricted target refuses. The substitute is that empty crate, `no_std`, with nix's feature names; it refuses to build on Unix. |
| `patches/sunset-server-channel.patch` | sunset 0.6.0 (the registry archive, sha256 `3b52312b…d78f`, staged by `scripts/stage-ssh.sh`, which refuses a hunk outside `src/`), for the SSH server. Upstream 0.6.0 (and upstream git at `62b98f3`) has no server API to end a session: a server can only drop the connection, so the client loses the exit status; and it answers a client's EOF with its own at once, so output after the client's stdin ends is lost or rejected by OpenSSH. Four hunks, each upstream-shaped and generic (nothing ABSD-specific). (1) `Channel::handle_eof` echoes EOF only in the client role; for a server EOF is the half-close RFC 4254 5.3 defines. (2) `Channel::send_allowed` reports no room after this side's EOF or close, so `write_channel` cannot send data after them. (3) `Channels::{send_eof, send_exit_status, send_close}` build the packets sunset already defines (`ChannelEof`, `ChannelRequest` `exit-status` with `want_reply = false`, `ChannelClose`), each at most once; EOF and close use the existing deferred-packet path, and exit-status reports the existing recoverable `BusySend` while output is congested. (4) `Runner::{send_eof, send_exit_status, close_channel}` expose them on the server runner only. No protocol, cryptography, key exchange, or authentication code changes; sunset's own tests (31) pass on the patched tree. Not addressed: channel slots are released only with the connection (four per connection; the server uses one), and `exit-signal` has no sender (ABSD has no signals). |
| `ssh/Cargo.toml`, `ssh/Cargo.lock` | The SSH server's own workspace, so sunset's closure (RustCrypto ed25519/x25519/ML-KEM/ChaCha20-Poly1305/AES-CTR/HMAC-SHA-256, `getrandom 0.4`) stays out of the root lock. `getrandom 0.4` selects its upstream RDRAND backend on ABSD through the target's existing `getrandom_backend="rdrand"` flag; no ABSD entropy code. `ssh/user-linker.ld` links the repository's linker script so the repository's `.cargo/config.toml` applies unchanged. |
| `patches/smoltcp-0.14-absd-isn.patch` | smoltcp 0.14.0 (the registry archive, sha256 `b6f8b28a…980f`, staged by `scripts/stage-smoltcp.sh` into `.staged-smoltcp/`, which refuses a hunk outside `src/` and checks the patch's own sha256; reached by `[patch.crates-io]` from the root, `ssh/`, `tls/` and `quic/` workspaces), for `absd-net`'s TCP. Upstream takes every TCP initial sequence number from the interface's one PCG32 generator (`socket/tcp.rs` `random_seq_no`, shared with DNS ids and ports, the DHCP xid and the IPv4 id start), so two ISNs a peer observes on its own connections recover the generator and predict every later ISN: blind injection and hijack. One file, `src/socket/tcp.rs`: `Socket::set_isn_secret([u8; 16])` installs a 128-bit key, and each ISN is RFC 6528's `M + F(localip, localport, remoteip, remoteport, secretkey)`, M a 4-microsecond clock (`Instant::total_micros() / 4`) and F the low 32 bits of SipHash-2-4 (core's `SipHasher`) over the local address, local port, remote address and remote port (ports big-endian) under the key; a socket without a key refuses `listen` and `connect` with `InvalidState` and never falls back to the generator (a SYN reaching a keyless listener is dropped). smoltcp's own unit tests keep their fixed ISN 10000 and a zero key; they were not run (their dev-dependencies are not in the archived registry). `absd-net` draws the key per stack from `Link::fill_entropy` (RDRAND) and keys every socket it creates; host tests and mutants in `net/src/tests/entropy.rs`, `scripts/test-net-seed-mutants.py`. Not addressed: the clock is the stack's millisecond tick, so M advances in steps of 250. |

## Licensing and attribution

A carried patch contains upstream's lines as context and removals, and
ABSD's lines as additions. Upstream's terms continue to apply to upstream's
lines. The licence of ABSD's lines is not decided, so the patch files carry
no licence identifier; they are also content-pinned by
`scripts/verify-inputs.sh`. `provenance.toml` is the checked record.

| Patch | Upstream | Upstream terms |
| --- | --- | --- |
| `patches/rust-1.95.0-absd-std.patch` | rust-lang/rust 1.95.0, `library/` | MIT OR Apache-2.0. Upstream attributes `library/**` to "The Rust Project Developers (see https://thanks.rust-lang.org)". The new `absd` platform files reuse upstream's sibling implementations, so they are derived from the standard library, not only applied to it. |
| `patches/sunset-server-channel.patch` | sunset 0.6.0 | 0BSD ("Sunset SSH is (c) 2022-2024 Matt Johnston and contributors"). No notice condition. |
| `patches/smoltcp-0.14-absd-isn.patch` | smoltcp 0.14.0, `src/socket/tcp.rs` | 0BSD ("Copyright (C) smoltcp contributors"). No notice condition. |
| `patches/ring-absd.patch` | ring 0.17.14, `build.rs` | ISC: `build.rs`'s own header (Copyright 2015-2016 Brian Smith); ring's LICENSE defers to per-file terms. ABSD's added lines are first-party (Apache-2.0). |
| `patches/pulse-nq-load-support-absd.patch`, `patches/pulse-absd-frame-pressure.patch` | constellation-monitor at `81c2354` | Apache-2.0, with a `NOTICE`. The frame-pressure patch copies most of one Pulse crate. |
| `patches/ag-store-absd.patch`, `patches/ag-loopctl-absd.patch` | AG at `21c8da0` | Apache-2.0. |
| `patches/nq-absd.patch` | NQ-NG at `8057441` | Apache-2.0. |
| `patches/nightshiftd-absd.patch` | Nightshift at `e2675dd` | Apache-2.0, with a `NOTICE`. |
| `patches/sqlite-3.54.0-clock.patch` | SQLite 3.54.0 amalgamation, `sqlite3.c` | Public domain, as declared by the upstream source header; first-party additions follow the repository's first-party policy. |

Vendored crates: `vendor/README.md`.

### Terminal metadata patch (private operator usability integration)

`patches/sunset-terminal-metadata.patch` applies after the existing sunset
server-channel patch to the same pinned 0.6.0 archive (0BSD, Matt Johnston
and contributors). It exposes the already parsed PTY TERM and character
size, and delivers existing RFC 4254 window-change requests through a server
event with the existing request reply lifecycle. There is no terminal-mode
interpretation or authentication change. The terminal service consumes the
metadata; invalid TERM is omitted and unknown dimensions remain unknown.
The staged patch is apply/reverse checked and included in verify-inputs.

### Public-key signature patch (#234 management credential class)

`patches/sunset-pubkey-signature.patch` applies after the two patches above.
It adds one read-only accessor, `ServPubkeyAuth::signature_verified`, which
returns the field sunset already keeps: whether the signature was verified,
or the request was only a query asking whether the key would be accepted.
sshd binds the management credential class only to a verified signature,
never to a query. There is no authentication logic change. It is
apply/reverse checked and included in verify-inputs.

AG clock delta: the carried `ag-loopctl` `now_unix_ms` uses one fallible civil
status sample on ABSD and refuses unknown/stale values before dated operations.
Unix retains SystemTime. No AG manifest, lock, schema or stored event changes.
NQ and AG carry no new profile-digest input changes.

`vendor/getrandom-rdrand` preserves the 0.4.3 RDRAND algorithm with module-path
and cfg syntax adaptation only; archive correspondence is tested. Runtime
error/FFI glue is fallible; the std adapter alone exits. Existing crypto
getrandom dependencies and every Cargo.lock remain unchanged.
