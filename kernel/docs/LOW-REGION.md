# Low-base address spaces (split root)

Status: demonstrated in development on x86-64, one CPU, QEMU 10.2.1 with KVM and TCG. Not release qualification. Compiled only into a kernel built with the `low-region` feature (which implies `linux-l1`, where the declared-image and supervision calls live). Every other kernel is unchanged: its roots, entry stubs and return paths are the ones it had.

## Why

Fixed-address foreign executables are linked low. A static FreeBSD program, for example, is linked at 2 MiB, which is inside the kernel's own identity map: the kernel is linked at 1 MiB and reaches all of RAM through PML4 entry 0. The #155 candidate admitted such images by laying a user window over the kernel's first-GiB tables and trusting one loader not to collide. Its review found that a declared page could replace the page holding the IDT in the process's own tables, which is ring 0 on the next interrupt.

## Invariant

**No root carries a user-accessible table and the kernel's table under the same PML4 entry, and no user-accessible table is ever anything but a frame the address-space code allocated to that process and zeroed.**

It is a property of how roots are built (`src/vm.rs`), not of a check in a loader:

| Root | PML4 entry 0 | PML4 entry 1 | PML4 entry 256 (alias) |
|---|---|---|---|
| boot | kernel PDPT, supervisor | absent | kernel PDPT, supervisor |
| ordinary process (`vm::create`) | kernel PDPT, supervisor | process PDPT, user | kernel PDPT, supervisor |
| low-base process (`vm::create_low`) | process PDPT, user | absent | kernel PDPT, supervisor |

The kernel PDPT is linked only from supervisor entries. Mapping functions reach tables only through the process's own directory list, never through the root, and nothing copies a kernel entry into a process table. So a low-base process that declares a page at the kernel's IDT address gets its own zeroed page there; the kernel's IDT is a different frame that this root maps only at `KERNEL_ALIAS_BASE + address`, supervisor-only. `vm::low_base` reads the layout from the root itself (the user bit of PML4 entry 0), so there is no separate flag to disagree with it.

An address space has exactly one user region. A low-base space has no ordinary region and an ordinary space has no low one; `RegionPlan::insert` refuses a plan that mixes them and `vm` refuses any page outside the root's own region. The low-base region is `[LOW_REGION_MIN, LOW_REGION_END)`: from 64 KiB up to the size of the ordinary region (1 GiB in the default geometry, 3 GiB with `builder-large-envelope`); the first 64 KiB is never mapped.

## Declaring one

`SPAWN_DECLARED_BEGIN` accepts BEGIN version 2 (`VERSION_LOW_BASE`): the same 64-byte record as version 1, with every region and the initial thread pointer inside the low-base region. It is accepted only for a supervised declaration, so a native program cannot be placed low; native ELF loading uses `Region::new`, which refuses low addresses in every build. Version 1 is unchanged and never accepts a low address. The frame charge of a low-base image is computed exactly as for an ordinary one (the root, PDPT, directory and leaf counts are the same shape). Low-base declarations are refused while user SMP is enabled: application processors have no split-root entry path.

The layout is not specific to any personality. A Linux, FreeBSD or other supervisor that needs fixed low addresses declares version 2; one that does not keeps version 1.

## Entering and leaving a split root (x86-64, BSP)

The kernel is linked at identity addresses, and under a low-base root those addresses belong to the process. This is the conventional split-root arrangement (as in kernel page-table isolation): the kernel is never executed, and no kernel data is touched, at an identity address while a low-base root is loaded.

- The BSP's IDT, GDT, TSS, double-fault stack and every gate target are named through the alias, which every root maps. `SYSCALL` enters through the alias as well.
- Each gate lands on a thunk (`src/split_root.S`). The thunk looks at the loaded root: if PML4 entry 0 is a user entry it loads the boot root, and if the stack pointer is an alias address it converts it to identity. Then it jumps to the unchanged identity stub. The decision is read from the root, so it cannot be stale.
- Every path that selects a user root goes through `load_user_root`. For a low-base root it stays on the boot root and records the root in `SPLIT_USER_ROOT`; otherwise it loads the root and clears the record. `split_iretq`, used in place of every `iretq`, completes a return to ring 3 of a low-base process: it raises RSP0 to its alias, moves to the alias stack and alias code, loads the root, and returns.
- Where the kernel abandons a user context (reaping it, switching the CPU away) it clears the record. A return to ring 3 that found no record would stay on the boot root, where low addresses are the kernel's supervisor-only identity map: the process would fault and the kernel would not be exposed. NMI and machine check do not honour the interrupt flag, so each runs on its own IST stack (entries 3 and 4, named through the alias like the double fault's) whatever the stack pointer holds, including in the instructions after `SYSCALL` where it is still the process's. Taken in ring 0 they are fatal, as before; taken in ring 3 they end the process.
- While the kernel serves a low-base process it runs on the boot root. It never needs the process's mappings loaded: all access to user memory already goes through a software walk of the process's tables (`src/user_memory.rs`), which follows user-accessible entries only and refuses addresses at or above `USER_ADDRESS_LIMIT`, so the alias is never a user address.
- CPU identity is anchored on the GDT's storage; `cpu::descriptor` removes the alias offset before comparing.
- A kernel without the feature refuses BEGIN version 2 at decode, with the error and at the point it refused it before the version existed.
- Boot refuses to continue if CR4.PGE or CR4.PCIDE is set: a global or tagged kernel translation would survive the root switch.

## Evidence and limits

- `make low-region-host-test`: `examples/low_region_vm.rs` runs the production `src/vm.rs` over a host arena with a stand-in kernel hierarchy, maps the whole kernel image range including the IDT page into a low-base root, writes forged bytes through the kernel's copy path, and checks that kernel tables and frames are byte-identical, that everything reachable through user entries is process-owned, and that teardown returns every frame. The mutant `absd_mutant_low_root_shares_kernel` (the #155 arrangement) must fail it. `scripts/test-low-region-fixture.py` pins the guest child's bytes to its assembly source.
- `make low-region-test`: boots the fixture `user/src/bin/low_region.rs`. A supervised low-base child, with writable regions over `[1 MiB, 20 MiB)` (the kernel's image, IDT, GDT, TSS, per-CPU area and boot page tables at their identity addresses), overwrites all of it from ring 3, spins across timer interrupts, verifies its bytes, makes a supervised call whose buffer and reply destination are low addresses, and exits 0; twice, with exact frame return. The declarations that must be refused (version 1 with low addresses, unsupervised, mixed, outside the region, the alias) are refused first.
- Not covered: physical hardware, SMP, a machine check, an NMI in the entry or return instructions themselves (one injected NMI run is recorded in the lane notes, not a gate), the `udev-experiment` interrupt stub (the two features do not compile together), AArch64 (refused at compile time), and any timing or cost measurement of the added entry instructions.

## Accounted Linux supervision

A managed foreground personality in a live inherited FSD account can stage
a low-base supervised image through the ordinary construction syscalls.
On x86-64, a kernel with both `low-region` and `frame-admission-v0` returns
`SPAWN_CONSTRUCT_DECLARED_V1` from the declared-construction probe. The
profile still requires the BSP for the foreign child.

- Invoke `SPAWN_CONSTRUCT` with `SPAWN_CONSTRUCT_DECLARED | SPAWN_NO_FSD |
  SPAWN_NO_SPAWN` and a two-word record containing the addresses of the
  version 2 BEGIN and its region vector. The optional display label applies
  to the process record. Construction inherits the parent's account issue
  and bound ancestry. The child has its declared stack and no native startup
  handle vector, FSD channel, or direct Session grant.
- Use `SPAWN_LOAD` with this token and a declared region LOAD record.
  Content is sequential within each region. The common stage checks the
  complete aggregate length. ATTACH and COMMIT_R have no role for this kind.
- Use `SPAWN_COMMIT` to publish, or `SPAWN_ABORT` to discard. COMMIT rechecks
  the caller, exact child, and the live inherited account. A same-token LOAD
  or COMMIT failure retires the unpublished construction. An abandoned stage
  is retired with the constructor. Subtree end covers the published child.

Before LOAD, the kernel reserves the declared charge for the process's
mapped and initially empty regions, shared page-table levels, and kernel
stack. The supplied budget is a ceiling. The accounted path reserves the
exact validated charge and spends no bootstrap frame-admission capability.
The historical `SPAWN_DECLARED_BEGIN` wire retains its legacy creation
check and bootstrap reservation policy. An accounted caller gets no legacy
creation right from either path.
