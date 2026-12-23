# Kernel fixed-frame measurements and gate

## Scope and method

Base `c81ed9d84e88d88820abd363e2f70905807ab8fd` was built with rustc 1.98.0,
`RUSTC_BOOTSTRAP=1` and `RUSTFLAGS=-Zemit-stack-sizes`. The linked ELFs were
read with `llvm-readobj-18 --elf-output-style=JSON --file-header --sections
--symbols --stack-sizes`, both with and without `--demangle`. Record addresses
decoded from `.stack_sizes` key coverage. Exact raw mangled names key exceptions.
For an unmeasured address, `llvm-dwarfdump-18 --debug-aranges` must resolve one
compilation unit whose normalized `DW_AT_name` and `DW_AT_comp_dir` path is under
the remapped `/rustc/<commit>/library` sysroot. The x86-64 development profile was
measured with its default incremental setting and again with `CARGO_INCREMENTAL=0`;
code generation changes both frame sizes and which spawn functions remain outlined.
ARM64 used the ordinary `arm64-build` target with `ABSD_ARM_KERNEL_CFG=-Zemit-stack-sizes`.

The complete demangled inventories are in the lane's
`evidence/base-x86-frames.tsv` (2,121 records),
`evidence/base-x86-nonincremental-frames.tsv` (1,696 records), and
`evidence/base-arm64-frames.tsv` (694 records). Multiple names for one compiler
record remain separate rows in those files. Artifact SHA-256 values are beside
them. The measurements are fixed frame sizes in the linked image, not total
stack use: nested calls, entry assembly, interrupt frames, dynamic allocation,
and stack switches need separate analysis. Ninety-one sized x86-64 linked addresses
have no records and are proven to belong to precompiled sysroot compilation units
(97 raw names because six addresses each have two aliases). Symbol spelling alone
is never provenance: workspace-emitted core code, including a generic instantiated
by a workspace crate, needs a record. Every linked address needs its own record even
when several addresses share one raw name, and each record must name exactly the
raw and demangled symbol aliases carried at that address, including zero-sized
function aliases. Only positive-sized `.text` functions require missing-record
provenance. Sized `None` or `Object` symbols in `.text`, and sized functions
outside `.text`, are outside that coverage.

## Stack inventory

| Stack | Capacity | Assignment |
|---|---:|---|
| x86-64 BSP boot | 32 KiB | `boot_stack_bottom..boot_stack_top`, plus a separate 4 KiB canary below it |
| Process kernel | 32 KiB | Eight contiguous pages per process in the default profile |
| Builder-process kernel | 64 KiB | Sixteen pages with `builder-profile`; its larger spawn path is outside these default-profile measurements |
| Per-CPU entry/exit | 16 KiB | `CpuLocal::entry_stack`; idle RSP0, user exception handling after the pivot, and exit work. RSP0 points to the process stack while that process runs in userspace. |
| Per-CPU report | 8 KiB | `CpuLocal::report_stack`; kernel exception reporting |
| Per-CPU transition | 16 KiB | `CpuLocal::transition_stack`; CPU-switch and departure work |
| IST1 | 16 KiB | `CpuLocal::double_fault_stack`; double fault and AP spurious entry |
| IST2 | 16 KiB | `AP_IPI_STACK` for an AP IPI; unset on the BSP |
| BSP IST3 and IST4 | 8 KiB each | Dedicated BSP NMI and machine-check stacks, respectively |
| Legacy AP boot | 16 KiB per AP | `AP_BOOT_STACK`, used before the ordinary AP entry stack |
| Legacy AP entry | 16 KiB per AP | `AP_ENTRY_STACK` for the legacy AP fixture path |
| Legacy AP unexpected/fault (IST2) | 16 KiB per AP | `AP_FAULT_STACK`; the later AP-user IDT instead uses IST2 for IPI |
| ARM64 initial entry | 64 KiB | Assembly `entry_stack` |
| ARM64 per-CPU entry and transition | 64 KiB each | Two arrays in each `CpuLocal` |

The process kernel stacks also have a 4 KiB painted red zone. That detects a
write after it happens; it is not an unmapped guard page and does not cover the
CPU-owned, boot, or IST stacks.

## Measured call paths

The direct-call walk includes call return addresses and direct tail jumps. It is
a lower bound where an indirect target is unresolved, not a proof of maximum
stack depth. The preserved `base-x86-stack-paths.log` and
`base-x86-nonincremental-stack-paths.log` contain the chains and instruction
sites.

- `kernel_main` on the BSP boot stack peaks at 25,464 bytes incremental and
  25,448 non-incremental. The chain is `kernel_main` (1,432) ->
  `ahci_check::run` (9,304) -> `ahci_check::write` (9,400) ->
  `ahci_check::run_pattern` (4,632) -> `ahci_check::pattern` (584) ->
  panic/report tail (64). This leaves 7,304 and 7,320 bytes respectively.
- `user_syscall_dispatch` on a default process kernel stack peaks at 22,880
  bytes incremental and 22,016 non-incremental. The deepest chain is staged
  spawn through `staged::begin_inner`, `spawn_from`, `RegionPlan::native`, and
  `RegionPlan::insert`. The independent syscall estimator, including its entry
  accounting, reports 23,056 bytes incremental. Both fit 32 KiB; these
  measurements do not qualify the separate 64 KiB builder profile.
- Before the fix, the `user_exception` structural estimate on a 16 KiB CPU entry
  stack peaks at 16,104 bytes incremental and 18,088 non-incremental. The latter
  is the estimator's full chain, including a later CPU-identity failure branch.
  The separate BSP overflow witness is the prefix through the call to
  `Runtime::post`: 16,704 bytes, or 16,712 including the assembly call to
  `user_exception`, against the 16,384-byte entry stack. Recovery reaches that
  call in `Step::SetIdle`. The common chain reaches `idle_loop` ->
  `sched::prepare_runnable` -> `xhci::keyboard::progress`; incremental then
  calls `recovery::successor` (5,208), while non-incremental folds the large
  successor construction into `progress` (14,184). This is the class-1 finding.
  The AP trace is not an overflow witness: it crosses an assembly stack switch
  and follows the keyboard pump through a BSP-only branch.
- `kernel_exception_report` peaks at 2,056 bytes incremental and 1,832
  non-incremental. It fits both the 8 KiB report stack and the 16 KiB IST1
  double-fault stack. Auxiliary AP roots are at most 1,144 bytes in the
  preserved intermediate ELF: `ap_ipi_observe` and `ap_unexpected` peak at 984,
  `ap_user_timer` at 1,112, and `ap_user_kernel_enter` at 1,144. No near-limit
  AP IPI, spurious, or legacy unexpected-fault path was found.

The class-1 fix replaces the by-value `Runtime` return and `Option` replacement
with `recovery::start_successor(&mut Runtime)`, reconstructing the fenced
keyboard generation in its existing allocation. It preserves the stable
controller, observation, retry, and recovery-test state and does not change an
ABI. In the preserved final linked ELFs, `user_exception` falls to 5,616 bytes
incremental and 5,264 non-incremental; `keyboard::progress` has fixed frames of
984 and 1,000 bytes respectively. Older `fixed-x86*` logs describe an
intermediate helper and are not evidence for the final in-place implementation.

## Process stack with executable and runtime memory

Measured at `3e13e5a04a66ebe3f71cbab8742c40a851371d60` on x86-64 with
rustc 1.98.0 (`88d9e12ae`), LLVM readobj 18.1.3 and GNU objdump 2.42.
Each row is a fresh ordinary `dev` link (`opt-level=2`, panic abort,
kernel no-red-zone flags, default init profile) from
`make check-kernel-stack-frames KERNEL_BUILD_ARGS="--locked --offline --features …"`.
UP enables `memory-object-experiment,executable-memory-experiment,frame-admission-v0`.
SMP adds `runtime-memory-smp,smp-operator`. Each uses the stated
`CARGO_INCREMENTAL` value.

| Build | Incremental | Dispatcher walk (B) | Estimator with syscall entry (B) | Interrupt and fault charge (B) | Combined accounted depth (B) | Headroom in 32,768 B | Headroom after 2,048 B reserve |
|---|---:|---:|---:|---:|---:|---:|---:|
| UP | 1 | 13,296 | 13,472 | 1,894 | 15,366 | 17,402 | 15,354 |
| UP | 0 | 12,448 | 12,624 | 1,846 | 14,470 | 18,298 | 16,250 |
| SMP | 1 | 13,296 | 13,472 | 1,894 | 15,366 | 17,402 | 15,354 |
| SMP | 0 | 12,448 | 12,624 | 1,766 | 14,390 | 18,378 | 16,330 |

The walker uses linked call sites, return addresses and tail jumps, including
callees below 4 KiB. In all four links the deepest dispatcher chain runs through
`staged_spawn::call`, `staged::begin`, `staged::begin_inner`, `spawn_from`,
`load_process`, `RegionPlan::native`, `RegionPlan::insert` and the bounds-check
panic tail. The directly comparable historical values above are 22,880 and
22,016 bytes. Both BSP and AP `int 0x80` entries add 168 bytes (40 hardware,
120 register saves, eight for the call). The estimator also charges the
eight-byte call into the terminal panic handler, where the original walk
stops before the call. The separately walked kernel
enter/leave, ring-3 timer and stack page-fault calls stay below the syscall
maximum. The Linux syscall entry is outside these feature sets.

The interrupt gates clear IF. The linked `sti; pause; cli` runtime-memory
wait can take an interrupt with 536 bytes live on the process stack in either
incremental build, 968 in non-incremental UP, and 1,024 in non-incremental SMP.
The table charges the largest examined same-stack IRQ path even at the
dispatcher maximum to allow for other interruptible waits. The BSP PIT has a
short ring-0 return, and the serial, block, AP ACK and xHCI entries are smaller
than the BSP stop/IPI path. The AP local timer can also run on the interrupted
process stack. The charge uses whole structural walks of the BSP stop/IPI and
AP timer handlers, including their ring-3 branches, so the sum combines
independent maxima. The BSP stop/IPI contributes the larger charge in all four
links. It adds its `user_stop_ipi` walk (1,640, 1,592, 1,640 and 1,512 bytes
in row order) to 40 hardware bytes, up to 15 for hardware alignment,
120 register-save bytes and an eight-byte return address. FPU state is stored
in CPU-local storage. The historical table charges 71 bytes for one fault's
hardware entry and normalized vector/error pair. The AP identity lookup adds
48 bytes before the report-stack pivot. The nesting limit below accounts for
the lookup, a synchronous terminal entry, and one terminal NMI.

All four fixed-frame gates passed with zero exception entries. The largest
recorded frames were 4,088 bytes with incremental compilation and 3,608
without it. `staged_spawn::construct_call` was 296 and 280 bytes respectively.
With no exception rows, the historical alias-key churn is moot on this
revision.

The headroom figures apply to the modeled paths. The advisory estimator
reported the same two cycle findings in every build (`SpawnAccounting::admit`
and the escrow issuer-release cycle) and leaves indirect formatting and event
callbacks unresolved. The walk also inherits the estimator's limitations at
branch joins, terminal handlers and stack switches. Native stack high-water
and the final composed kernel remain unmeasured.

## AP exception nesting before the report stack

The AP-user IDT sends NMI and machine check to the common exception path with
IST 0. Double fault uses IST1 and AP stop/IPI uses IST2. The BSP uses IST1 for
double fault and dedicated IST3 and IST4 stacks for NMI and machine check.

The pre-pivot read can fault even though normal bring-up is ordered to avoid
that case. `ap_local` in `src/cpu_identity.S` does not use GS: it executes
`sgdt`, derives the CPU from the private GDT, and reads `AP_USER_CPU_LOCAL`,
`AP_CPU_COUNT`, and the identity bytes. Those objects are static kernel data
in `src/cpu.rs`. `src/boot.S` initially maps the first GiB with present,
writable 2 MiB leaves; `kernel_map::protect` preserves each frame and mapping
while tightening permissions. The AP trampoline loads `boot_pml4`, and
`install_ap_descriptors` installs the private TSS/GDT and publishes identity
before `lidt`. An unreadable AP-local page or invalid GDTR after that point
can therefore fault in the lookup, while NMI or machine check can interrupt
it independently of ordinary mapping validity. AP bring-up before per-CPU
setup does not reach this IDT.

The common AP entry checks the saved RIP on a CPL0 arrival before looking up
the CPU. Four half-open RIP ranges select the nested path:
`[ap_user_exception_0, ap_user_page_fault_lookup_end)`,
`[ap_user_exception_common, ap_user_exception_common_lookup_end)`,
`[ap_user_exception_kernel, ap_user_exception_kernel_lookup_end)`, and
`[ap_user_exception_nested, ap_user_exception_nested_end)`. Each lookup-end
label immediately follows its `ap_local`, so the first three ranges include
the entry, guard, and lookup instructions but exclude everything after the
lookup. In particular, the CPL3 boot-CR3 load, CPU-entry-stack switch,
TSS.RSP0 store, and calls to `ap_user_kernel_enter` and `user_exception` take
the ordinary report path if an NMI interrupts them. CPL3 arrivals keep their
existing dispatch and do not execute the guard.

A matching CPL0 delivery skips the lookup and remains on the current stack.
The terminal path attempts `APNEST` on COM1 with at most 65,536 line-status
polls per byte, writes debug-exit value 42 (QEMU status 85) when the device
exists, and halts with IF clear. It uses only registers and port I/O, with no
stack or AP-local accesses. IF does not gate NMI, but delivering an NMI masks
further NMIs until an `IRET`; the terminal path never executes `IRET`. Thus
one NMI can interrupt a terminal path entered synchronously, and its
terminal-range RIP sends that delivery directly back to the terminal path
without another lookup. No subsequent NMI can be delivered there. If the
original terminal delivery was itself an NMI, that masking is already in
force. This blocking argument covers only NMIs: `#MC` is not blocked by it
and also uses AP IST 0, so a deliverable machine check can add another
terminal frame even after the synchronous fault and terminal NMI.

The current INIT/SIPI path does not set `CR4.MCE`, so the fixed bounds below
hold while machine-check delivery remains disabled. If MCE is enabled later,
each additional terminal `#MC` adds a 64-byte delivery: 40 hardware bytes,
eight transient `clear_ac` bytes, and 16 vector/error bytes after alignment
has been established. For `k` such machine checks, add `64k` to each bound:
198/318 bytes without the terminal NMI and 277/397 bytes with it become
`198 + 64k`/`318 + 64k` and `277 + 64k`/`397 + 64k` for ring-0/ring-3
originals respectively. This guard does not bound `k`; without a separate
machine-check event bound, MCE-enabled execution has no finite bound here.

With machine-check delivery disabled, a persistent synchronous fault in a
protected identity lookup, followed by one NMI in the terminal path, can
consume at most one original entry and two terminal deliveries on the same
stack. For a ring-0 original entry, the conservative charge is 277 bytes:
119 for the first activation (40 hardware, up to 15 for alignment, 16 for
vector/error, and 48 for `ap_local` scratch), plus 79 for the synchronous
terminal delivery and 79 for the NMI terminal delivery. Each 79 consists of
40 hardware bytes, up to 15 for alignment, eight for transient `clear_ac`,
and 16 for vector/error. Without the terminal NMI, the bound is 198 bytes.
For a ring-3 original entry, allow another 120 bytes for GPR saves on the
TSS-selected kernel stack: 397 bytes with the NMI, or 318 without it. The
ring-3 epoch bump's 88 transient bytes occur before those saves and are not
live at a nested delivery. The terminal instructions themselves add no stack
bytes. An IST1 delivery charges its own stack.

These are entry charges for a surviving IDT and descriptors, readable
executable entry text, and enough writable stack for hardware delivery and
the assembly frames. The maximal sequence requires a persistent AP-local data
fault after the GDTR geometry checks; a malformed GDTR or a descriptor or IDT
mapping loss that prevents gate delivery is not a valid fixture for it. The
NMI-at-halt case also requires the debug-exit device to be absent, since
status 85 otherwise ends the guest. Instruction fetch and terminal execution
must complete without another synchronous exception, including a configured
debug trap or VMM-injected fault; any such terminal-RIP delivery can consume
another frame. Hardware delivery failure, machine checks while MCE is
enabled, further synchronous terminal exceptions, and post-lookup or Rust
reporting and recovery faults are outside the fixed bounds.

## Functions over 4 KiB at base

“Inlined” means that configuration has no separate record for that name, not a
zero-byte path. “Reviewed” means the measured reachable path fits its named
stack and the function has an explicit gate exception. The two xHCI recovery
rows are the class-1 exception: they are fixed rather than allowlisted.

| Function | Incremental bytes | Non-incremental bytes | Disposition |
|---|---:|---:|---|
| `absd_kernel::acpi::parse_madt` | 8,744 | 8,744 | Reviewed boot path |
| `absd_kernel::acpi::read_root::<absd_kernel::acpi_boot::Physical>` | 4,728 | 4,744 | Reviewed boot path |
| `absd_kernel::acpi_boot::report` | 11,720 | 11,656 | Reviewed boot path |
| `absd_kernel::ahci_check::run` | 9,304 | 9,288 | Reviewed explicit boot check |
| `absd_kernel::ahci_check::run_pattern` | 4,632 | 4,632 | Reviewed explicit boot check |
| `absd_kernel::ahci_check::write` | 9,400 | 9,400 | Reviewed explicit boot check |
| `absd_kernel::gpt::compare_backup::<absd_kernel::block::BlockError, absd_kernel::block::publish_as::{closure#1}>` | 8,296 | 8,312 | Reviewed boot publication |
| `absd_kernel::gpt::survey::<absd_kernel::block::BlockError, absd_kernel::block::publish_as::{closure#1}>` | 9,512 | 9,512 | Reviewed boot publication |
| `absd_kernel::ivrs::parse` | 4,712 | 4,680 | Reviewed boot path |
| `absd_kernel::native_installer::install::<absd_kernel::native_install::Target>` | 4,312 | 4,312 | Reviewed explicit bootstrap install |
| `absd_kernel::native_installer::token::<absd_kernel::native_install::Target>` | 4,280 | 4,264 | Reviewed explicit bootstrap install |
| `absd_kernel::partition_check::run` | 5,256 | 5,256 | Reviewed explicit boot check |
| `absd_kernel::sched::spawn_from::<[u8]>` | 8,392 | inlined | Reviewed boot/process spawn |
| `absd_kernel::sched::spawn_from::<absd_kernel::sched::UserImage>` | 8,392 | inlined | Reviewed process spawn |
| `absd_kernel::sched::spawn_from::<absd_kernel::staged_spawn::PrefixImage<absd_kernel::sched::UserImage>>` | 8,392 | 8,312 | Reviewed process spawn |
| `absd_kernel::sched::spawn_image` | inlined | 8,392 | Reviewed process spawn |
| `absd_kernel::sched::spawn_transferred` | inlined | 8,408 | Reviewed process spawn |
| `absd_kernel::staged_attachment::attach_with_receivers::<absd_kernel::sched::staged::attach::{closure#2}, absd_kernel::sched::staged::attach::{closure#3}>` | 6,312 | 6,312 | Reviewed process syscall |
| `absd_kernel::syscalls::staged_spawn::call` | 9,048 | 8,360 | Reviewed process syscall |
| `absd_kernel::syscalls::staged_spawn::construct_call` | 6,376 | 6,344 | Reviewed process syscall; +16 for the execute-memory request word (non-incremental not remeasured) |
| `absd_kernel::syscalls::syscall_spawn_image` | 6,952 | 6,456 | Reviewed process syscall |
| `absd_kernel::syscalls::syscall_spawn_many_copy` | 6,312 | 6,296 | Reviewed process syscall |
| `absd_kernel::xhci::keyboard::initialize` | 8,536 | 7,928 | Reviewed initial boot enumeration |
| `absd_kernel::xhci::keyboard::progress` | 9,512 | 14,184 | **Class 1 on 16 KiB CPU stacks; fixed in place** |
| `absd_kernel::xhci::keyboard::recovery::successor` | 5,208 | inlined | **Class 1 on 16 KiB CPU stacks; fixed in place** |

ARM64 has eight records over 4 KiB, all on process spawn/attachment paths:
`staged_spawn::call` 9,056; `spawn_from::<[u8]>` 8,400;
`spawn_from::<UserImage>` and its staged prefix instantiation 8,368 each;
`syscall_spawn_image` 6,992; `staged_spawn::construct_call` and staged
attachment 6,352 each; and `syscall_spawn_many_copy` 6,336. ARM64 nested-call
analysis was not part of the cheap auxiliary measurement, so these are reported
without a class-1 claim rather than treated as proof of safety.

## Build-time gate

`make check-kernel-stack-frames` performs a separate Cargo build with stack
metadata in an invocation-owned temporary directory under
`$(CARGO_TARGET_DIR)/stack-frames`, selects the unique linked `absd-kernel`
executable from Cargo's JSON records, and opens and measures that held image
through its file descriptor. An ordinary Cargo build cannot know the private
build root and substitute its ELF before the open. The checker copies the held
bytes to `stack-frames/debug/absd-kernel` for subsequent diagnostics, then removes
the temporary build output. `make check-all` reaches the gate through `check`.
The checker fails on a missing or unreadable image, malformed or unexpected
missing metadata, a wrong ELF format, an invalid allowlist, or a frame over its
ceiling. Parsing is fail-closed: an unrecognized Cargo record, stack-record
shape, symbol type or size, DWARF header, attribute, range, or other reader-output
line is an error rather than a skipped record. The supported real symbol types
are `Function`, `Object`, `File`, and `None`, with nonnegative integer addresses
and sizes. The DWARF parser accepts the emitted x86-64 DWARF32/v2 aranges and
DWARF32/v4 CU forms, including four-to-eight-digit abbreviation offsets,
multi-entry CU range lists, and zero-length CU range entries. Empty or reversed
aranges remain invalid. Cargo input is limited to validated `compiler-artifact`,
`build-script-executed`, and `build-finished` records.

The default ceiling is **4,096 bytes**, half the smallest active stack (the
8 KiB report stack). This forces review before one fixed frame consumes most of
that stack; it is deliberately not a claim that 4 KiB of total depth is safe.
GPT lookup and installer I/O
use the default ceiling. The boot callers borrow one 13 KiB scratch area
for the 128-entry survey table and two 4 KiB runs. A failed acquisition
refuses the operation before I/O. The table's populated length is local to
each survey, and release clears both I/O buffers before reuse.

Separate entries in `budgets/kernel-stack-frame-allowlist.tsv` cover the
distinct crate hashes in the two x86-64 configurations. Each records its maximum observed byte ceiling and the
bounded path that justifies it. Growth above an exception's ceiling also fails.
A plain raw name applies only when one linked address owns that exact name;
LLVM local alias suffixes are never stripped. `RAW_NAME@0xADDRESS` restricts that
raw identity to one reviewed address, and a comma-separated address list can name
several addresses for the same raw identity. An address cannot appear without a
raw name, demangled names do not grant exceptions, and neither form can transfer
a ceiling to another symbol at the same address. A key must have a Rust v0 `_R`
or legacy `_ZN` prefix that `llvm-cxxfilt-18` successfully demangles; either form
may carry one `.llvm.<digits>` suffix. Unmangled and malformed keys fail before
any ceiling lookup.

`scripts/test-kernel-stack-frames.py` exercises the real parser and verdict
path with 35 synthetic linked-ELF controls: the 4 KiB boundary, a 24 KiB planted
array, exact and exceeded raw exceptions, raw-plus-address disambiguation,
address-only, unmangled and demangled rejection, legacy mangling, symbol
substitution, duplicate raw names, sized and zero-sized hidden symbol aliases,
symbols outside missing-record coverage, LLVM suffix ownership, both workspace
`precondition_check` copies, positive and ambiguous DWARF provenance, deceptive
sysroot paths, unsupported DWARF records, measured sysroot frames,
backreferenced workspace instantiation, Cargo artifact selection, valid and
malformed build-script records, unrecognized Cargo records, pathname replacement,
malformed and truncated input, unknown symbol types and sizes, absent metadata,
and allowlist errors.
The separate planted source tree adds a reachable,
non-inlined `kernel_stack_planted_fixture` with a 24 KiB local array to
`kernel_main`. Its effective source is base `c81ed9d8` plus
`evidence/planted-frame.patch`, the commit-A xHCI rewrite, and the candidate
checker, allowlist, and gate wiring. Its ordinary build succeeds. The real
build-mode gate must exit nonzero, name that fixture, and report a measured
frame greater than 4,096 bytes; the compiler may add bytes to the array size, so
the control does not require an exact byte string. An ordinary image without
metadata already fails closed and is not a substitute for this negative control.
