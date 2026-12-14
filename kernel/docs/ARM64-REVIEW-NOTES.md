# ARM64 Port Review Notes (Commits `e66c9bf` & `91b97d1`)

Review of the ARM64 boot restoration, Apple Silicon development loop, and
interactive serial shell (`e66c9bf`, `91b97d1`, plus the working-tree edit to
`kernel/scripts/arm64-shell-test.py`).

No production code has been modified by this review; each finding below is left
for follow-up fixes and paired with automated checks in the test suite and
pipeline so progress can be verified directly.

## Follow-up

The findings below describe the reviewed commits. The follow-up fixes
use a shared six-bit exception class decoder for dispatch and reporting
(`ISS2` occupies bits 55–32), select the pinned toolchain for the entire
build, and enable the QEMU shell's PL011 FIFO with separate error counters.
All three incompatible feature pairs have negative build tests.
The raw editor keeps split CRLF as one terminator. The terminal probe checks
for an extra prompt and then verifies that a further LF submits an empty
line. Physical receive interrupts remain future work. See
[ARM64.md](ARM64.md#automated-checks) for current commands and CI coverage.

## Verified Strengths

- **All existing ARM64 gates pass under both HVF and TCG:**
  `arm64-host-test` (1,389 tests), `absd-abi` (60), `absd-user` (65),
  `absd-fbcon` (11), `cargo fmt --all -- --check`, `portability-markers-test`,
  `arm64-weak-memory-test`, `arm64-first-light-test` (6 boots / 75 checks),
  `arm64-test` (HVF & TCG), and `arm64-shell-test` (HVF & TCG).
- **Stack alignment fix (`kernel/src/arch/aarch64/cpu.rs`):** Wrapping
  `entry_stack` and `transition_stack` in `#[repr(C, align(16))] struct Stack`
  with the compile-time assertion on `ENTRY_TOP` and `TRANSITION_TOP` fixes a
  real EL1/pre-MMU stack-pointer alignment hazard, and `boot.S` consumes the
  symbolic offsets cleanly.
- **Pre-MMU Device-memory safety (`serial.rs`, `serial_stall.rs`):** Deferring
  `LOG.byte` and exclusive RMW (`fetch_add`) until after `mmu()` sets
  `BOOT_ROOT` prevents exclusive-access faults on Device-attributed pre-MMU RAM
  under HVF while preserving `KLOG userspace handoff retained early message`.
- **Init spawn unification (`kernel.rs`, `init_entry.rs`, `sched.rs`):**
  Consolidating ARM64 init onto `spawn_with` + `grant_bootstrap_execute_memory`
  + `activate_spawn` eliminates the dead `spawn()` wrapper and reduces
  `RootGrants::Granted` to one call site per architecture.

---

## Findings to Fix

### 1. `build-arm64.sh` fails when invoked outside `kernel/` (toolchain mismatch)
- **Where:** `kernel/scripts/build-arm64.sh` (`objcopy="$(rustc --print target-libdir)/../bin/llvm-objcopy"`)
- **Repro:** From the repository root, run:
  `ABSD_ARM_BUILD=/tmp/absd-cwd-test sh kernel/scripts/build-arm64.sh`
- **Cause:** `build-arm64.sh` computes `$root` so it should work from any
  directory, but calls `rustc --print target-libdir` in the caller's working
  directory. Outside `kernel/`, `rustup` does not read
  `kernel/rust-toolchain.toml` (`1.98.0`), picks up the host's default
  toolchain (which lacks `llvm-tools-preview`), and exits with
  `Install rustup component llvm-tools-preview or set LLVM_OBJCOPY`.
- **Fix:** Resolve the toolchain path from `$root`:
  `objcopy="$(cd "$root" && rustc --print target-libdir)/../bin/llvm-objcopy"`.
- **Automated check:** `make -C kernel arm64-contracts` (`build_script_cwd_independent`).

### 2. `build-arm64.sh` rejects comma-separated feature lists containing `arm64-shell`
- **Where:** `kernel/scripts/build-arm64.sh` (`if [ "$features" = arm64-shell ]; then`)
- **Repro:** From `kernel/`:
  `ABSD_ARM_BUILD=/tmp/absd-comma-test ABSD_ARM_FEATURES=arm64,arm64-shell sh scripts/build-arm64.sh`
- **Cause:** Exact string comparison fails whenever `arm64-shell` is combined
  with `arm64` (the style used throughout `kernel/docs/ARM64.md` and
  `kernel/Makefile`), leaving `ABSD_ARM_SHELL_ELF`, `ABSD_ARM_HELLO_B_ELF`,
  `ABSD_ARM_SLEEPER_ELF`, and `ABSD_ARM_TRAP_ELF` unset.
- **Fix:** Match `arm64-shell` as a comma-delimited token:
  ```sh
  case ",$features," in
      *,arm64-shell,*) ... ;;
      *) ... ;;
  esac
  ```
- **Automated check:** `make -C kernel arm64-contracts` (`feature_comma_arm64_shell`).

### 3. `cargo clippy -- -D warnings` fails on `absd-arm64`
- **Where:**
  - `kernel/src/arch/aarch64/serial.rs:40` (introduced in `e66c9bf`):
    `clippy::needless_range_loop` on `for i in 0..EARLY_LEN { ... EARLY_LOG[i] ... }`.
  - `kernel/src/arch/aarch64/kernel.rs:69` (pre-existing):
    `clippy::missing_safety_doc` on `pub unsafe fn psci(...)`.
  - `kernel/src/arch/aarch64/kernel.rs:173` (pre-existing):
    `clippy::write_with_newline` on `write!(serial, "ABSD ARM PANIC: {info}\n")`.
- **Fix:** In `serial.rs`, iterate via a raw pointer slice to satisfy both Rust
  2024 `static_mut_refs` and clippy:
  `for &b in &(*core::ptr::addr_of!(EARLY_LOG))[..EARLY_LEN]`. Add `# Safety`
  docs to `psci` and use `writeln!` in `panic`.
- **Automated check:** `make -C kernel arm64-clippy` and `make -C kernel arm64-contracts`.

### 4. `arch/aarch64/mod.rs` does not mask `EC` out of `ESR_EL1`
- **Where:** `kernel/src/arch/aarch64/mod.rs:109` (`let ec = esr >> 26;`)
- **Cause:** In ARMv8.x, `ESR_EL1[36:32]` holds `ISS2` (nonzero under
  `FEAT_LS64`, `FEAT_GCS`, `FEAT_S1POE`, etc.). Shifting right by 26 without
  masking `& 0x3f` leaks `ISS2` into `ec`, causing `matches!(ec, 0x20 | 0x24)`
  to return `false` and misclassifying a lower-EL fault as a non-user fault.
  (Check `kernel/src/arch/aarch64/kernel.rs` `esr >> 26` sites too.)
- **Fix:** `let ec = (esr >> 26) & 0x3f;`.
- **Automated check:** `arm64_prop_tests::aarch64_memory_fault_ignores_upper_iss2_bits`
  in `make -C kernel arm64-host-test` / `arm64-prop-test`.

### 5. Shell raw-terminal line editor bugs and testability (`kernel/user/src/bin/shell.rs`)
- **Where:** `kernel/user/src/bin/shell.rs:59-92`
- **Issues:**
  1. **ANSI escape sequence leakage:** Pressing arrow keys (e.g., Up Arrow
     `\x1b[A`) drops `\x1b` in `_ => continue`, then echoes and appends `[` and
     `A` as printable ASCII into the command line.
  2. **Stale `previous_cr` across commands:** After a `\r`-terminated command
     completes, `previous_cr` remains `true`. If the next input starts with
     `\n`, that newline is silently swallowed instead of submitting an empty
     line.
  3. **Host testability:** Because the line-editing state machine is inline in
     `no_std` `main()`, it cannot be unit- or property-tested on the host
     without booting QEMU.
- **Suggested fix:** Extract the line editor into a small pure `no_std` struct
  (e.g., in `absd-user`) that handles CSI/escape skipping, clears or scopes
  `previous_cr` appropriately, and can be property-tested directly for
  chunk-boundary invariance.
- **Automated check:** `make -C kernel arm64-contracts` (`shell_terminal_hygiene`
  via `scripts/arm64-shell-prop-test.py --check-terminal-hygiene`).

### 6. PL011 RX operates at 1-byte effective depth and silently drops overrun status
- **Where:** `kernel/src/arch/aarch64/kernel.rs:135-139` (`uart_receive`) and
  `kernel/src/arch/aarch64/serial.rs:290-299` (`rx::poll`)
- **Observation:** In `kernel/build/arm64-shell/serial.log`, 196 bytes of
  scripted input produced `ARM SHELL INPUT reads=193 waits=181 dropped=0` —
  almost one blocking syscall and one 1 ms timer tick per single byte. Because
  PL011 `LCR_H.FEN` is never enabled, QEMU's PL011 models a 1-byte holding
  register. Pipe backpressure prevents drops under QEMU, but on real UART
  hardware without hardware flow control any burst > 1 byte at 115200+ baud
  will overrun between 1 ms scheduler polls.
- **Error-bit loss:** `read32(base) as u8` discards PL011 `UARTDR[11:8]`
  (`OE` overrun, `BE` break, `PE` parity, `FE` framing), so hardware overruns
  are never detected or counted in `input_dropped()`.
- **Suggested direction:** Enable PL011 FIFOs (or document the 1-byte polling
  bound explicitly for QEMU virt), inspect `UARTDR[11:8]` to account overrun
  losses honestly, and plan PL011 RX IRQ support (SPI 33 on QEMU virt) before
  high-throughput serial or physical-board console use.

### 7. Incompatible `arm64-shell` feature combinations lack compile-time guards
- **Where:** `kernel/src/arch/aarch64/kernel.rs:801-802`
- **Issue:** Combining `arm64-shell` with `arm64-first-light`,
  `arm64-smp-qualification`, or `arm64-console-dwapb-rk3568` is only caught at
  runtime (or accidentally fails on missing env vars in `build-arm64.sh`),
  unlike the compile-time `compile_error!` guards used elsewhere in the kernel
  (`host-fixture`, `builder-class-heap`, `frame-admission-v0` +
  `frame-reservation-experiment`).
- **Fix:** Add explicit `#[cfg(all(feature = "arm64-shell", ...))] compile_error!(...);`
  guards for incompatible ARM64 features.
- **Automated check:** `make -C kernel arm64-contracts` (`incompatible_feature_guards`).

### 8. `Makefile` target-specific `ARM64_OUT` overrides `ABSD_ARM_BUILD`
- **Where:** `kernel/Makefile:2029`
  (`arm64-shell-build arm64-shell arm64-shell-test: ARM64_OUT = $(CURDIR)/build/arm64-shell`)
- **Issue:** Passing `ABSD_ARM_BUILD=/tmp/custom make -C kernel arm64-shell-build`
  is silently ignored and writes to `kernel/build/arm64-shell` instead.
- **Fix:** Use `$(or $(ABSD_ARM_BUILD),$(CURDIR)/build/arm64-shell)`.
- **Automated check:** `make -C kernel arm64-contracts` (`makefile_shell_out_honors_env`).

### 9. Minor test-harness hardening in `arm64-shell-test.py`
- **Where:** `kernel/scripts/arm64-shell-test.py:21-28, 73-75`
- **Issues:**
  - `subprocess.Popen(..., stdout=subprocess.PIPE)` uses buffered I/O while
    `expect()` reads raw `os.read(guest.stdout.fileno(), 4096)` before
    `guest.communicate()`. Pass `bufsize=0` so the contract is explicit rather
    than accidental.
  - On `TimeoutError`, include the tail of `pending` in the exception message
    so CI/local failures show where the guest stalled without opening the log.

### 10. Unrelated working-tree cleanliness note
- `platform/userland/expected/hexdump-C` and
  `platform-kit/userland/expected/hexdump-C` currently have local modifications
  unrelated to the ARM64 kernel port.

---

## New Property Tests & Pipeline Targets

| Command (from repo root) | Scope |
| --- | --- |
| `make -C kernel arm64-prop-test` | Rust zero-dependency property tests (`arm64_prop_tests`) + seeded randomized QEMU shell property test (`arm64-shell-prop-test.py`). |
| `make -C kernel arm64-shell-verdict-test` | Host-only negative controls for `arm64-shell-test.py` (panics, wrong profile, dropped input, missing waits, premature EOF). |
| `make -C kernel arm64-clippy` | `cargo clippy -- -D warnings` on host lib/tests, `absd-arm64` (`arm64` & `arm64-shell`), and ARM64 user binaries. |
| `make -C kernel arm64-contracts` | Contract checks covering the open findings above (CWD build, comma features, `ABSD_ARM_BUILD`, incompatible feature guards, clippy, shell terminal hygiene). |
| `make -C kernel arm64-check-fast` | Unified Apple Silicon / local gate: fmt, workspace & kernel tests, property tests, shell verdict controls, markers, weak-memory model, HVF QEMU boots, and contracts. |
| `make -C kernel arm64-check-full` | `arm64-check-fast` + TCG parity (`arm64-test`, `arm64-shell-test`) + `arm64-first-light-test`. |

Structured JSON summaries for pipeline runs are written to
`kernel/build/arm64-pipeline/result.json`.
