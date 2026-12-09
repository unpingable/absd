# Linux L1 native execution plan

Source: the exact `lane/kimi-linux-l1-20261127` head named by the execution receipt, based on accepted kernel `0bbed75c696acdfa73d7c69019d2f91b1a7cdb6c`. Accepted platform pin is `19697f22a3863118cadf529d79d842e012e12d13`; this increment changes kernel/userspace only and has no platform dependency.

Scope: one ordinary isolated guest on Gojira (preferred) or Servo, using the established rootless QEMU 8.2.2 route and stock `external-test` runner. No Crow QEMU, no new harness, no credentials, no physical host, no Preview 3 input, and no qualification claim.

## Exact L1 run

In a fresh isolated checkout of the commit, run:

```sh
CARGO_BUILD_JOBS=1 MAKEFLAGS=-j1 make linux-l1-test
cp build/external.serial.log linux-l1.serial.log
python3 -I scripts/check-external-output.py --print linux-l1.serial.log
```

The target builds the real kernel and userspace, creates the ISO, boots it once, and checks the captured output. Preserve the complete serial log and build receipt. Require all of the following:

- QEMU status 3 (the stock runner's successful debug-exit status), plus `EXTERNAL status=0 frames=0 processes=0 cells=0 pipes=0`, `EXTERNAL WORKLOAD OK`, and `ABSD BOOT OK`.
- Decoded bytes exactly: `LINUX L1 OK\nLINUX L1 ABSD OK\nLINUX L1 NEGATIVES OK\n` (three framed lines, 51 bytes).
- `USER EXIT pid=<child> status=0` for the Linux process and `USER EXIT pid=<wrong-personality> status=81` for the unselected-image negative control.
- No `ABSD PANIC`, `KERNEL FAULT vector=`, `LINUX L1 FAILED`, or timeout.
- Host fixture identity check passes for the exact embedded `linux_l1.elf`: SHA-256 `0f0e38353299aaec2c4af36622427478dd9c449dadd426ae293d92faba8016c8`. The same file has already executed on Linux with exact stdout `LINUX L1 OK\n` and status zero.

The kernel answers the invalid pointer (`-EFAULT`) immediately without a supervisor request. The three serviced calls are bad fd (`-EBADF`), unsupported syscall with all six argument registers checked (`-ENOSYS`), and valid stdout write. The userspace supervisor also checks wrong-ABI reply, duplicate/stale reply, and missing `RIGHT_FOREIGN`. Ordinary returns must preserve pre-call arithmetic flags and DF with IF set and TF, NT, RF, and AC clear. The unselected native control additionally enters with NT set and verifies its sanitized return before exiting 81. These markers are printed only after native wait observes the required statuses.

## Native-only control

After preserving the L1 log, run the same checkout without the optional feature:

```sh
CARGO_BUILD_JOBS=1 MAKEFLAGS=-j1 make external-test
cp build/external.serial.log native-only.serial.log
```

Require the stock external input comparison, `EXTERNAL status=0 frames=0 processes=0 cells=0 pipes=0`, `EXTERNAL WORKLOAD OK`, `ABSD BOOT OK`, and no distress lines. This checks that ordinary ABSD external workloads do not depend on Linux compatibility.

## Required init-headroom rebinding

Adding `user/src/linux.rs` changed the init-source digest, so the current `budgets/served-init-headroom.toml` is intentionally stale. Do not edit its hash or reuse merge74's measurement as if it covered this source.

After the L1/native-only runs, use the established merge74 census procedure at the current head, with two complete ordinary served boots at 256 MiB and features `frame-admission-v0,e24-headroom,e24-init-census`. Preserve both raw serials and source/image identities. Generate the candidate record with:

```sh
python3 -I scripts/generate-init-headroom.py \
  --serial census-1.serial.log --serial census-2.serial.log \
  --receipt census/combined-census-receipt.json \
  --evidence-reference linux-l1-kimi-20261127/census/combined-census-receipt.json \
  --owner linux-l1-kimi-20261127
make init-headroom-check
```

Return the generated record, source hash, evidence hash, raw serials and checker output. The existing ten-frame margin and its independent-review obligation remain unchanged; this is measurement, not acceptance or a new qualification framework.

## Cleanup and limits

Preserve serial logs, decoded output, source/binary hashes, and runner status. Retire only the fresh isolated build/staging outputs owned by this run after evidence is fetched; leave all pre-existing files and other tenants alone. Confirm no run-owned QEMU or container remains.

NOT RUN and not claimed: the original #155 fixture linked at `0x400000` (requires #255 low-address placement and safe admission of its PT_NOTE/PT_GNU_STACK headers), libc, zstd, BusyBox, mmap, fork, execve, signals, SMP, dynamic ELF, supervisor crash/restart, reply-loss settlement, or general Linux compatibility.
