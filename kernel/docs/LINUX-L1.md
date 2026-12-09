# Linux x86-64 L1 execution environment

Status: implementation and host verification; native ABSD execution demonstrated in development. The run in `docs/NATIVE-LINUX-L1-PLAN.md` (`make linux-l1-test`, one isolated KVM guest boot) has been observed passing at the composed kernel 451417f4. That is a development observation, not qualification, and this page is not a general Linux compatibility claim.

## Selected environment

Build the kernel with the opt-in `linux-l1` feature. Only `spawn_image` accepts `SPAWN_LINUX` (bit 40), and only when that feature is present. ELF class, machine, OS/ABI byte, pathname, and file contents do not select a personality. Every other native spawn route continues to reject the flag.

A Linux child starts with `PERSONALITY_LINUX`. The parent's process handle gains `RIGHT_FOREIGN` in addition to wait and kill. Duplication can narrow that right away. Read and reply require the exact process handle and right; process handles cannot be transferred to children. SMP-enabled placement is refused before construction in this increment.

## CPU entry and return

The BSP configuration sets EFER.SCE, IA32_STAR, IA32_LSTAR, and IA32_FMASK. The new `linux_syscall_stub` runs only for the real x86-64 `SYSCALL` instruction. It saves user RSP in CPU-owned storage, switches to the current TSS kernel stack, and synthesizes ABSD's ordinary 20-word saved frame. Return uses `iretq`.

Linux argument registers are RDI, RSI, RDX, R10, R8, R9. RCX becomes return RIP and R11 becomes sanitized return RFLAGS; RAX carries the result. Return preserves arithmetic flags and DF, sets IF, and clears TF, NT, RF, and AC before every `iretq`, including supervised replies. An unselected process executing `SYSCALL` receives `-ENOSYS`, not an ABSD-native call. A Linux-selected process executing `int 0x80` also receives `-ENOSYS`; its syscall number is never dispatched as a native ABSD number.

## Request/reply boundary

The kernel captures one outstanding request per process incarnation. A request contains version, personality, pid, incarnation, request id, number, six arguments, payload length, and at most 256 payload bytes. For Linux `write` (1), the kernel validates and copies the payload from the child's address space before blocking. A bad pointer returns `-EFAULT` without a supervisor write. A longer payload returns `-EINVAL`.

`foreign_read` (68) copies the current request to the supervisor or returns `-EAGAIN`. `foreign_reply` (69) accepts the 48-byte reply only when personality, pid, incarnation, request id, and outstanding state all match. A correct reply changes only RAX and resumes once. Wrong-ABI, stale, duplicate, and stopped-process replies do not commit RAX or resume the child. At syscall entry and before scheduler selection, loss of the parent's current FOREIGN handle fails a pending or new supervised call once with `-EIO`; it never leaves an unsupervised request asleep indefinitely. Linux `exit` and `exit_group` do not require supervision. Supervisor restart/replacement is still unsupported.

The userspace personality owns Linux syscall numbers and fd representations. It maps fd 1 to its explicitly held native Console write, returns `-EBADF` for other fds, and returns `-ENOSYS` for unsupported calls. Native write errors propagate as errors; no synthetic success is produced. Linux `exit` (60) and `exit_group` (231) use ABSD's native process exit path.

## Fixture and shared comparison

`tests/fixtures/linux-l1/linux_l1.S` and `linux_l1.ld` build a static, non-PIE ET_EXEC at `USER_IMAGE_MIN` with one RX `PT_LOAD` and no `PT_INTERP`. GNU `as` and `ld` produce a Linux-targeted binary; it is not compiled for ABSD. The identical bytes run on Linux and are embedded unchanged by `user/build.rs`.

The binary checks bad fd, bad pointer, unsupported syscall, all six argument registers, and valid-write RAX/RCX/R11/RFLAGS before printing `LINUX L1 OK` and invoking `exit_group(0)`. Each ordinary return is compared with the pre-call flags and must retain IF without TF, NT, RF, or AC. Its failure path includes an ABSD `int 0x80` fallback. The unselected native control also enters `SYSCALL` with NT set, verifies sanitization and IF, then exits 81 through native `int 0x80`; successful Linux and ABSD-Linux execution never uses that fallback.

Verify with:

```sh
make linux-l1-host-test
```

Expected SHA-256: `0f0e38353299aaec2c4af36622427478dd9c449dadd426ae293d92faba8016c8`. The host target executes the original on Linux and proves that altered bytes are refused.

`make linux-l1-test` is the dedicated external-workload boot. It also compares the exact embedded ELF with the host-executed original and its pinned digest. `make external-test` without the feature remains the native-only control.

## Unsupported and unproved

No libc, dynamic ELF, low-address placement, general `mmap`, larger address-space regions, fork, execve, signals, threads, file table beyond fd 1, SMP, supervisor crash/restart, stale-service recovery, applied-effect/reply-loss settlement, zstd, BusyBox, procfs, or general Linux compatibility is implemented or claimed. The original #155 raw fixture linked at `0x400000` also carries PT_NOTE and PT_GNU_STACK headers that the current loader rejects; it requires both #255 placement and separately reviewed safe admission of those non-LOAD headers.

L1 is a routing and authority witness only. Useful static applications require their actual syscall, memory, file, and lifecycle dependencies to be implemented and independently accepted next. The declared-image foundation for that work is in `docs/LINUX-L2.md`.
