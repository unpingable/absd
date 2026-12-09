# FreeBSD binaries

Status: one unmodified static FreeBSD executable demonstrated in development on x86-64, one CPU, QEMU 10.2.1 with KVM and `-cpu host`. Not supported, not release qualification, and not a FreeBSD personality: a test supervisor that answers the calls one program makes.

There is no FreeBSD code in the kernel. A FreeBSD program is a supervised declared child with two properties that already exist for any personality:

- **A low-base image** (docs/LOW-REGION.md). Static FreeBSD executables are not position independent; this one is linked at 2 MiB, inside what is the kernel's identity map in an ordinary address space.
- **Foreign wire version 3** (docs/FOREIGN-WIRE.md) with the x86-64 `SYSCALL` convention and a tag of the supervisor's choosing. FreeBSD reports an error by setting the carry flag with the errno in RAX; the supervisor writes exactly that in its replies. The kernel forwards every call and ends the child when the supervisor says so.

The low-base layout is behind the kernel feature `low-region`, which is off by default and stays off: whether any kernel should carry a split root by default is part of the owner's pending root-layout decision (architecture memo M1). Nothing here makes FreeBSD binaries runnable on a default kernel.

Everything FreeBSD-specific is user-space library code, used by a small embedding program:

- `user/src/elf_image.rs`, shared with the Linux personality: ELF64 x86-64 program headers to declared regions. It knows the file format and the declared-image wire and no operating system; the caller states the ELF type, OS/ABI byte and placement, and judges every non-load header (see "The shared loader" below).
- `user/src/freebsd_elf.rs`: what makes an executable FreeBSD's (OS/ABI byte, fixed address, no interpreter or dynamic section, the FreeBSD ABI note).
- `user/src/freebsd_stack.rs`: the initial stack (arguments, environment, auxiliary vector, stack canary) and the entry instructions.
- `user/src/freebsd.rs`: starting the child and answering its calls. The embedding program supplies a `Host`: the files behind descriptors 0-2, which paths the child may open and how, their bytes and sizes, and where writes go. The personality keeps the descriptor table (lowest free descriptor, one offset each, up to 64) and the FreeBSD flag and errno encodings.
- `user/src/bin/freebsd_sha256.rs`: the test program, about a hundred lines: the fixture, one generated input file, the console.

One detail is worth knowing. FreeBSD enters a program with RDI pointing at the argument block and the stack aligned as after a call. A declared image starts with a stack pointer only, so the supervisor declares one extra page holding five instructions of its own that set RDI and RSP and jump to the program's entry. The kernel gained no "initial registers" interface for this.

## The shared loader

`elf_image::layout(bytes, expect, placement, other)` reads one ELF file. `expect` is the ELF type and OS/ABI byte the personality accepts; `placement` is a bias added to every address and the window the result must lie in. Each `PT_LOAD` becomes one page-aligned image region whose content is the segment's file bytes at the segment's address; every other program header is passed, in file order, to the caller's `other`, whose refusal ends the parse there. It refuses: a file that is not the expected kind; a header or segment outside the file; more than four loads or sixteen headers; a segment that is writable and executable, or not readable; a segment whose file offset and address disagree within the page; two segments on one page; anything outside the window. `Layout` then answers whether the entry point is executable, where the child sees a given file range, and which file bytes back a given address. `load_bytes` and `load_sources` copy content into the image being declared.

The Linux personality (`linux_elf`) uses it with a static PIE at the ordinary user base and adds its own rules (`PT_GNU_STACK`, RELR-only `PT_DYNAMIC`, GNU notes); its public interface and its tests are unchanged. The FreeBSD personality uses it with a fixed-address executable in the low region. The kernel is not involved: it parses no ELF.

## The fixture

`tests/fixtures/freebsd/sha256` is FreeBSD 15.1's `sha256` (`sbin/md5`), built on FreeBSD 15.1 with the base system's clang 19.1.7 and LLD, statically linked, unmodified, sha256 `614443dd…691f6fbb`. `scripts/test-freebsd-fixture.py` checks the hash, the FreeBSD OS/ABI byte and ABI note, the 2 MiB link address, FreeBSD's toolchain strings, and that no GNU or Linux marker occurs in the file. It replaces the static glibc executable that the #155 candidate labelled as BSD; no Linux or GNU binary is part of this work.

It cannot be rebuilt on the development hosts: none runs FreeBSD. Rebuilding needs a FreeBSD 15.1 machine or VM with the base toolchain and source tree (`make -C /usr/src/sbin/md5 NO_SHARED=yes`); until one exists the executable is carried as an imported binary with its hash pinned. Its licence record is in `provenance.toml`; the notices of the components linked into it (jemalloc, gdtoa, compiler-rt) are in `tests/fixtures/freebsd/NOTICE.*`, one file per component.

## What runs

`make freebsd-sha256-test` boots the supervisor, which generates a 1 MiB file (byte i is `(i * 31 + 7) mod 256`), offers it to the child as `/input.bin`, and runs `sha256 /input.bin`. The child's own output must be

    SHA256 (/input.bin) = 06b7bbfb7824aa03382051691630eb26de85102d1b08a81e907ec0744cd8a286

where the digest was computed on the host with `sha256sum` over the same bytes, not taken from the program under test. The child runs twice and must print that line and exit 0 through the supervisor's end verdict both times; the first run also grows the supervisor's own stack, so every frame must return across the second. With supervised copy the 1 MiB file takes 35 requests (the 64 KiB file took 275 with 256-byte replies).

The supervisor answers these FreeBSD calls: `exit`, `read`, `write`, `pread`, `pwrite` (through the descriptor table to the host), `open` and `openat` (relative to the current directory only; the host decides which paths exist), `close`, `getpid`, `fstat`, `lseek`, `mmap` and `munmap` (anonymous memory from one declared arena, never reused), `mprotect` and `madvise` (accepted, no effect), `sysarch` (set the FS base, both call forms), `clock_gettime` (the supervisor's tick count), `sigprocmask` and `sigaction` (no signals exist; old state reads as empty), `thr_self`, `issetugid`, `getrandom` (the supervisor's own user-mode RDRAND draws; refused if the CPU has none, and then the run fails rather than use a fixed value). It declines `ioctl` (ENOTTY), `readlink` (ENOENT), `__sysctl` (ENOENT), `cpuset_getaffinity` and `exterrctl` (ENOSYS). Any other call gets ENOSYS and is listed in the output as `FREEBSD UNANSWERED call=N`, which fails the expected-output comparison.

## Limits

One thread, no signals, no directories, no sockets, no `fork` or `exec`, no `dup` or `fcntl`, no dynamic linking. Reads and writes move through the supervisor's buffer by supervised copy (below), up to the buffer's size (64 KiB in the test) per piece and as many pieces as the call asks for; `fstat` reports that size as `st_blksize`, which is what FreeBSD stdio sizes its buffer by. Memory the child unmaps is released but its addresses are not reused; the arena is 32 MiB. The frame budget is declared up front for the whole arena. The measurement conditions are the ones in the status line; nothing here was run on hardware or under SMP.

## Bulk transfer

The bytes of `read`, `write`, paths and structures move by supervised copy, operations 3 (from the child) and 4 (to the child) of `SYS_SUPERVISED_MEMORY` (77), defined in `absd_abi::foreign::SupervisedCopy`. It is the conventional `process_vm_readv`/`process_vm_writev` shape, bounded: one call names a range of the child, a buffer of the supervisor, a length of at most 64 KiB and the request id the child is parked on. The kernel offers it only for a version 3 child parked on exactly that request, under `RIGHT_SUPERVISE_MEMORY` (the right that already governs the reply payload's write into the child); it checks both whole ranges (the child's readable or writable as the direction needs, the supervisor's the other way) before moving a byte, then copies page by page with no kernel buffer, so a refused call copies nothing. Version 1's 256-byte read and the reply payload are unchanged; the FreeBSD supervisor no longer uses either.
