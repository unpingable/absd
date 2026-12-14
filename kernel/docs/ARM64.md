# Bounded ARM64 virtual platform

## Apple Silicon development

Use a native arm64 terminal with Xcode Command Line Tools, Homebrew, rustup
and Python 3. From the repository root, install the kernel dependencies once.
The host's default Rust toolchain stays unchanged. The kernel directory
selects Rust 1.98.0 through `rust-toolchain.toml`.

```sh
brew install qemu
rustup toolchain install 1.98.0 --profile minimal \
  --target aarch64-unknown-none,aarch64-unknown-none-softfloat \
  --component llvm-tools-preview,rustfmt,clippy
```

The build uses `LLVM_OBJCOPY` if set, then `llvm-objcopy-18` on PATH, then
the toolchain's bundled `llvm-objcopy`. It also needs `sha256sum` (available
with Homebrew coreutils on systems that lack it).

| From the repository root | Result |
| --- | --- |
| `make -C kernel arm64-build` | Build freestanding user ELFs and `kernel/build/arm64/kernel.img`. |
| `make -C kernel arm64-run` | Stream one guest boot to the terminal. |
| `make -C kernel arm64-test` | Check a boot within 120 seconds and keep `kernel/build/arm64/serial.log`. |
| `make -C kernel arm64-host-test` | Build the guest fixtures and run the kernel library tests on the ARM64 host. |
| `make -C kernel arm64-shell` | Boot production init and the freestanding console shell. |
| `make -C kernel arm64-shell-test` | Drive the shell and save `kernel/build/arm64-shell/serial.log`. |

The run and test targets use QEMU `virt-8.2`, GICv3, one vCPU, 512 MiB
and no disks or network. They select HVF with the host CPU on Apple
Silicon. There is no automatic retry under emulation. On other hosts
they default to TCG with a Cortex-A72. Use `ARM64_ACCEL=tcg` to request
that configuration on the Mac.

The `arm64-run` and `arm64-test` targets run the portability workload. Deliberate user
faults are part of the test. Look for `ARM A2 OK` followed by
`ARM PSCI POWEROFF`. A kernel panic can also power off QEMU with a zero
exit code, so use `arm64-test` for a pass/fail verdict. There is no
interactive shell or Platform service boot in this image.

For broader coverage, run the multicore checks under HVF and the
early hardware diagnostics under TCG. The HVF suite probes EL2 for up
to two minutes and records a skip in `kernel/build/arm64-gic/result.json`
if the guest never starts. The diagnostic suite includes EL2 entry.

```sh
make -C kernel arm64-gic-test ARM64_GIC_ARGS="--accel hvf --full-smp"
make -C kernel arm64-first-light-test
```

## Automated checks

From the repository root on an ARM64 host, run the following targets.

| Command | Coverage |
| --- | --- |
| `make -C kernel arm64-check-fast` | 24 checks covering host tests, guest boots, the interactive shell, build contracts and guest Clippy. |
| `make -C kernel arm64-check-full` | Adds six first-light boots and, when using HVF, a second boot and shell test with TCG. |
| `make -C kernel arm64-clippy` | Checks host tests, kernel profiles and shell programs with warnings denied. |
| `make -C kernel arm64-shell-prop-test ARM64_PROP_SEED=42 ARM64_PROP_STEPS=20` | Replays a seeded sequence of interactive commands. |

The combined suite uses separate default output directories for each profile
and records its latest results in `kernel/build/arm64-pipeline/result.json`.
For individual builds, set `ABSD_ARM_BUILD` to select an output directory.
Use separate directories for the shell and portability images. The build
script also accepts comma-separated features such as `arm64,arm64-shell`.
The shell excludes first-light, SMP qualification and the RK3568 UART.

The GitHub Actions workflow runs Clippy and the full suite on an ARM64 Linux
runner under TCG. This produces 25 checks because the two TCG tests already
run in the fast suite. Download the run's artifact for JSON results and serial
logs. HVF coverage requires a local Apple Silicon run.

## Interactive ARM64 console

Start with `make -C kernel arm64-shell`. At the `> ` prompt try these
commands, one per line.

```text
help
hello-b
exit7
hello-b |
sleeper 60000 &
jobs
kill 1
wait
trap
quit
```

`exit7` returns status 7. A trailing `|` captures a program's output in a
pipe and reports its size. A trailing `&` starts a background job. The
argument to `sleeper` is a tick count (about 1 ms per tick). `trap` faults
only the child and returns control to the shell. Backspace and Delete
correct typing. The raw editor ignores CSI and SS3 cursor sequences.
CR, LF and CRLF submit a line. Adjacent CR and LF count once even across
reads or a prompt, so send a second LF to submit an empty line.
Init reaps remaining children before shutdown, so a long
background sleep can delay `quit`. A clean session ends with
`ARM SHELL RECLAIM OK` and `ARM PSCI POWEROFF`.

The `arm64-shell` feature has a separate image in `kernel/build/arm64-shell`.
Production init starts the shell with exactly one console handle. The
shell profile enables the PL011 FIFOs. The scheduler reads up to 64 bytes
per poll on the boot CPU, including on idle timer wakes. The shutdown line
`ARM SHELL UART` reports hardware overrun events and bytes discarded for
break, parity or framing errors. One overrun can represent several lost
bytes. The `dropped` count on `ARM SHELL INPUT` covers software FIFO loss.
The shell tests require all three counters to be zero. Receive interrupts
and sustained physical UART traffic remain unqualified. This profile is
single-core and has no filesystem or network services. The default test image retains its own init and fault fixtures.

## Candidate for the first physical boot

The [ODROID-M1](https://www.hardkernel.com/shop/odroid-m1-with-4gbyte-ram/)
uses the RK3568B2. Its [U-Boot configuration](https://github.com/u-boot/u-boot/blob/master/configs/odroid-m1-rk3568_defconfig)
selects the same early UART address as the RK3568 code here (`0xfe660000`).
The [board device tree](https://github.com/torvalds/linux/blob/master/arch/arm64/boot/dts/rockchip/rk3568-odroid-m1.dts)
selects serial2 at 1,500,000 baud. This makes the M1 a candidate for
testing. No physical boot has been verified here.

To compile the RK3568 diagnostic kernel separately from the VM, run from
the repository root. This produces `kernel/build/arm64-rk3568/kernel.img`.

```sh
make -C kernel arm64-build ABSD_ARM_BUILD="$PWD/kernel/build/arm64-rk3568" \
  ABSD_ARM_FEATURES=arm64,arm64-first-light,arm64-console-dwapb-rk3568
```

The image requires a bootloader and the M1's own device tree. The existing
`arm64-first-light-build` generates commands specifically for the YY3568.
Before booting the M1, check its firmware handoff, the final device tree
including RAM banks and reserved ranges, and placement at the fixed link
address `0x40080000`. The first goal is a serial capture ending in
`ARM FIRST LIGHT OK`. This diagnostic stops before userspace.

## Scope and qualification history

The source port derives from accepted ARM executable boundary `15651dc`.
Prior exact artifacts remain at custody commit `5b23232`; independent bounded
B1–B4 review is `dfaabb9`. Those evidence/review commits are references, not
ancestors imported into canonical source. This integration requires fresh
qualification of its exact combined source before acceptance.

`make arm64-build` builds the one-vCPU ARM kernel and shared portability task.
`make arm64-smp-build` enables the explicit qualification feature. SMP also
requires matching `absd-arm-smp=2` or `absd-arm-smp=4` boot arguments. Production
x86 AP guards and existing canonical authority targets remain intact.
`ABSD_ARM_BUILD` selects compiler output; qualification outputs use admitted
bulk storage. `ABSD_ARM_INIT_ELF` names another init image for the ARM
build; unset, it is the portability task. `make arm64-weak-memory-test` runs
the existing bounded model.
`make portability-x86-test` and `make semantic-differential X86_TRACE=...
ARM_TRACE=... DIFF_RESULT=...` exercise the same fixed-width semantic workload.
The x86 boot's verdict is `scripts/portability-markers.py`: each required
marker once, including the #231 `PORTABLE FAULT PC OK` and
`PORTABLE CRASH RECORD OK`, and no panic (`make portability-markers-test`
holds its negative controls).

The platform boundary is QEMU `virt-8.2`, explicit Mac/HVF, GICv2 or GICv3,
one/two/four vCPUs, RAM base `0x40000000`, and the previously bounded RAM/device
variants. GICv3 (2026-10-09): the tree's `arm,gic-v3` node selects a
system-register CPU interface (ICC_SRE/PMR/BPR1/IGRPEN1, IAR1/EOIR1, SGI1R),
one redistributor region whose per-CPU frame is found by affinity in
GICR_TYPER and woken through GICR_WAKER, the local interrupts (virtual timer
PPI 27, SGIs 1 and 2; no SPI is used) in group 1 and enabled per CPU, and
the distributor with affinity routing and group 1 enabled, an explicit
priority for each local interrupt and EOI mode 0; GICD_PIDR2 must say
architecture revision 3. GICv2 programming is unchanged (v2 boots gain the
`ARM GIC version=2` line, and the tree's GIC `reg` must now name two regions).
`make arm64-gic-test` (`scripts/arm64-gic-qualify.py`, receipts in
`docs/arm64-gic-20261009/`) is the acceptance: one vCPU under both versions
through the whole A2 suite, QEMU's own GICv3 tree re-packed and passed back,
that tree with an unknown `compatible` or two redistributor regions refused
by name before any GIC access, and two and four vCPUs under both versions
with every CPU receiving timer and IPI interrupts; the whole B1 suite on those
SMP boots is HVF-only (`--full-smp`): under TCG the weak-memory litmus cases
report a forbidden outcome, observed for GICv2 as well. The GICD_PIDR2 and
VLPI refusals have no control (QEMU offers no such tree) and are untested.
Under HVF the CPU's ID_AA64PFR0_EL1.GIC field reads 0 while QEMU still serves
the ICC registers, so the kernel reports that field and does not require it.
Entry at EL2 (2026-10-09, the same lane): the stub sets the minimum
ARMv8.0 non-VHE EL2 state before dropping to EL1 (HCR_EL2.RW only,
CNTHCTL/CNTVOFF, VTTBR, VPIDR/VMPIDR from MIDR/MPIDR, CPTR_EL2 with no
FP/SIMD or trace trap, HSTR clear, MDCR with the PMU left to EL1,
ICC_SRE_EL2 enabled when the CPU has the GIC system registers, SCTLR_EL1
at the ARMv8.0 RES1 value with MMU and caches off), records the entry
level, refuses EL3 entry and an EL2 whose E2H cannot be cleared, and PSCI
is reached by the conduit the tree's `psci` node names (`hvc` or `smc`, a
PSCI 0.2 or later binding required; anything else is refused by name,
untested, since QEMU regenerates the `psci` node of a passed-in tree). A
refusal before the tree is parsed powers off by `smc` when entered at EL2.
`ARM BOOT entry_el=N psci=...` is the first line after the banner once the
tree is parsed. The qualification repeats the single-vCPU and SMP boots
with `virtualization=on` (entry at EL2, conduit `smc`, as EL3 firmware and
U-Boot hand a kernel over), never skipped under TCG and skipped with a
recorded reason only where the accelerator fails before the guest runs
(HVF today). Not covered: FEAT_FGT/HCRX traps, FEAT_SVE/SME state,
SYSTEM_RESET by `smc`, firmware-left state beyond the registers the stub
sets, and CPUs newer than the Cortex-A72 model TCG ran. The kernel still
runs at EL1 only; no EL2 kernel or EL3 is claimed. No ITS, LPI, SPI, GICv4 or physical-board claim is made. B1 covers
synchronization, migration, stop/reclamation
and controlled memory probes; B2 covers the deterministic cross-ISA corpus;
B3 covers normalized user faults, stack growth and exact reclamation; B4 covers
the bounded RAM/virtio placement variants. A0–A3 runtime prerequisites provide
boot/MMU/EL0 and raw block/flush/readback/local Ethernet mechanisms.

B5 is **NOT STARTED**. Raw sector device checks are not filesystem format or
cross-ISA filesystem qualification. No physical ARM, arbitrary platform, served
boot, release, unbounded SMP/memory-model or live-generation transfer claim is
created by this source port. Context/frame representation stays ISA-local;
generic process/object/handle/authority policy consumes semantic accessors.
No exported replacement state schema or authority-rebinding rule is added.

Architecture/research campaigns that may outlive their starting canonical base
must receive an isolated branch and worktree at campaign inception. This keeps
accepted executable source, evidence custody and later canonical integration
as distinct boundaries. No branch-management framework is required.
