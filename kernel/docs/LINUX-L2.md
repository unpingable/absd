# Linux x86-64 L2 declared-image foundation

Status: declared-image construction, native and supervised thread pointers, supervised region back/release, and the original bounded-transfer cases are demonstrated in development. The BusyBox and musl supervisors now use foreign wire v3 and request-matched supervised bulk copies; the declared and transfer fixtures retain their v2 coverage. This tree adds host-tested syscall helpers and native candidates for `pwd`, `wc -c`, `head -n 1`, `sha256sum`, `basename`, `dirname`, `env`, `printf`, `uname`, and `uname -a`; those added applets and the v3 port still require their native run before they can be called demonstrated. This is not general Linux, musl, shell, filesystem, or release compatibility.

## Build opt-in

The kernel side of this document, calls 70 through 77 and the declared LINUX child state, is compiled only into a kernel built with the `linux-l1` feature. Every other kernel, including the default, operator, accounted, and frame-admission builds, has no dispatch arm or implementation for those numbers and answers them as unknown calls with `ERROR_NOT_IMPLEMENTED`. `scripts/test-linux-l2-abi-gate.py` holds each gate and rejects a mutant that drops one. The `linux-l2` feature selects only the userspace fixtures.

A supervised (LINUX) declared BEGIN is refused with `ERROR_NOT_IMPLEMENTED` while user SMP is enabled, exactly as `SPAWN_LINUX` is: application processors have no Linux `SYSCALL` entry. Unsupervised declared children are native processes and are not affected.

## Declared construction

The userspace personality parses ELF and supplies fixed-width records; the native kernel does not parse Linux ELF, auxv, paths, file descriptors, credentials, or Linux VM flags. Native ELF parsing and admission remain unchanged.

`SPAWN_DECLARED_BEGIN` (72) takes a 64-byte begin record and 1..16 64-byte region records. The begin record is `[version, region_count, entry, stack_pointer, initial_thread_pointer, frame_budget, supervision, foreign_wire_version]`. `SPAWN_DECLARED_LOAD` (73) takes `[region_index, content_offset, source_address, bytes]`; chunks are sequential within each region, nonempty, and at most 65,536 bytes. `SPAWN_DECLARED_COMMIT` (74) and `SPAWN_DECLARED_ABORT` (75) use the existing constructor-and-child-incarnation staging rules. Probes return `SPAWN_DECLARED_IMAGE_V1` and `SPAWN_INITIAL_STACK_V1` exactly.

Regions are page-aligned, nonoverlapping, inside the existing user envelope, and have kinds IMAGE, STACK, HEAP, ANONYMOUS, or GUARD. Writable+executable declarations are refused. Content must lie inside initially backed bytes; all other initial pages are allocated and zeroed. The complete declared frame commitment, including reservations, page tables, and the contiguous kernel stack, must fit `frame_budget`. Entry must be in RX, and the 16-byte-aligned stack pointer must be in a backed RW stack declaration. Declared stacks do not grow through the native demand path.

`frame_budget` is the caller's own number. In a build that reserves frames for children (`frame-admission-core`), BEGIN turns it into a reservation only for a caller holding supported frame-admission authority (`frame-admission-v0`), and COMMIT checks that authority again before publication. Any other caller's BEGIN is refused with `ERROR_NOT_ADMITTED` (-13) before a slot or frame is claimed; a build with the reservation core but no supported admission therefore refuses every declared BEGIN. In a build without reservations the budget is only the upper bound that validation applies to the declared charge. No BEGIN can withhold idle frames from other owners on the caller's word alone, and none yields an unreserved child where children are reserved.

Every header and descriptor is copied and validated before a child is claimed. Allocation, content, identity, or commit failure destroys the unpublished child and returns its resources. Publication uses the ordinary handle-install-then-activate sequence. Test-only allocation failure selection exists only with `spawn-image-rollback-test` and is absent from ordinary images.

An ordinary declaration uses `supervision=0` and wire version zero. A supervised declaration requires the capability bit and RIGHT_FOREIGN; memory, region, and thread-pointer rights are independent. Successful publication issues only the requested rights plus ordinary wait/kill. These rights cannot be duplicated or transferred to another controller. The v2 declared and transfer fixtures keep the 96-byte request and 320-byte reply codecs and their refusal behavior. The BusyBox and musl supervisors select v3 with the existing Linux personality tag and explicitly request all four supervision rights. No general filesystem, arbitrary Linux syscall, or public ABI promise follows.

## Supervised region mutation

`SYS_REGION_MUTATION` (76) requires `RIGHT_SUPERVISE_REGIONS` and the
exact blocked request identity. BACK and RELEASE operate on declared heap
and anonymous regions. BACK requires page-aligned, writable, nonexecutable,
never-backed extents. For a zero address, placement is decided from the
backing history in at most 33 trials (the region start and two candidates
per extent). The placement search does not read page tables. RELEASE
returns data frames and retains their backing history.

V1 retains the 512-page limit and its existing probe. V2 also accepts
larger BACK and RELEASE records for a parked V3 child. BACK preflights
the declared extent and the frame account, including any page tables.
Atomicity covers one record. An unsuccessful BACK returns all partial
data and table allocations and retains the preceding history for a retry.
The V2 cost grows with the admitted range while the child is parked.
The host example `l2_region_back` exercises the production transaction.

For the low-base x86-64 child, V2 also accepts a protection target of NONE,
read-only, read/write or read/execute over one contiguous span of backed
private pages. Each page must fit the declaration. Write access requires a
writable region and executable access requires a declared executable image
region. NONE keeps the frame and charge while removing user access. Every
page is validated before any PTE changes. The BSP completes the translation
fence before the child returns through the split-root path. A remote user
CPU does not own this root.

The development personality owns Linux break and mmap policy, including exact flags, fd, offset, protection, and length checks. Its mutation fixture uses an 8 KiB heap and a 68 KiB anonymous window: the released one-page mapping and subsequent disjoint 64 KiB mapping cannot share backing history. The BusyBox declaration uses the same 8 KiB heap and a 72 KiB anonymous window so `sha256sum` can hold its traced 68 KiB and 4 KiB mappings; its child frame budget is 325. The native sequence runs the identical fixture on Linux, checks fixed-collision and unsupported-mapping refusals, released-page faults, stale identities, missing rights, nonduplicable capabilities, allocation rollback, kills with back and release requests outstanding, and 1,024 address-selected back/release pairs with exact final frame return.

## Supervised memory and replies

`SYS_SUPERVISED_MEMORY` (77) retains its v1 operation that copies at most 256 bytes from an outstanding child's readable memory under `RIGHT_SUPERVISE_MEMORY`, using a versioned 24-byte header with an exact request ID and bounded payload record. The v2 request/reply codecs and payload refusal behavior are unchanged. Operations 3 and 4 provide request-matched bulk copies in either direction for a parked v3 child. Each call moves at most 65,536 bytes and checks both complete ranges before copying page by page, so that call's refusal copies nothing.

The BusyBox and musl supervisors move path strings, write/writev data, snapshot reads, signal masks, getcwd, and utsname through operations 3 and 4. The BusyBox and bulk supervisors also use those operations for readv and writable-file data. Their v3 replies carry registers only. A fixed result is completely built and its whole destination is checked before one copy. A snapshot read computes its count and checks the whole destination before its first copy. Write and writev first validate every iovec and read every source range before any host output, then use 65,536-byte pieces. Readv applies the same count and address limits, checks every destination before its first host read, and then fills the destinations in 65,536-byte pieces. The production Console adapter completes each piece through bounded 256-byte kernel writes, stopping on a real short write; a later host or copy failure after earlier progress returns the completed short count, and a failure before progress returns the error. No oversized request is silently reported as fully read or written.

The supervisor's per-request service guard prevents repeated `foreign_read` from repeating copies or native effects. Read and write offsets and seeks advance only after reply commit. Ordinary writes return the actual native count. Sendfile writes apply once and advance their source offset by the actual count independently of reply delivery. Wait/kill-only handles may be attenuated from a declared capability without copying any supervision right. Under owner ruling D-F1, controller loss ends a v2 child with the recorded `supervisor-lost` cause; v1 retains its separate `-EIO` behavior.

The native fixture runs the same bytes on Linux, including the intentional Linux short-read difference for a partly invalid destination. It covers good, bad, partly bad, read-only, and released-before-reply destinations; request 5 replay during request 6; duplicate replies; repeated read, back, release, short-write, and sendfile servicing with retained results; a 40-byte ordinary write; a 256-byte sendfile that returns 40; broken-writer `-EPIPE` results with no sendfile offset advance; close-then-kill controller loss; and per-variant exact frame return. `make linux-l2-transfer-test` runs these cases and the L1 control, and its outcome oracle requires exactly three serial `FOREIGN END ... cause=supervisor-lost` records.

## Pinned applets and restricted artifacts

`user/src/bin/linux_l2.rs` runs the unchanged Alpine `busybox-static 1.38.0-r8` executable with `./busybox.static` as `argv[0]` and `AT_EXECFN`. The personality implements only the captured startup and applet calls: saved FS/TID, personality IDs 1000, virtual signal masks, declared memory, `open` for one read-only snapshot or the bounded writable fixture, read/readv/write/writev/sendfile, close, signed `lseek`, checked vectors with at most sixteen iovecs, output `fcntl(F_GETFL)`, `ioctl(TIOCGWINSZ)=ENOTTY`, a virtual-root `getcwd`, and `uname`. The writable fixture is per-child memory named `writable.txt`, opened only read/write with `O_LARGEFILE`, capped at 256 bytes, and returns a partial count at its boundary or `ENOSPC` when no progress is possible; it is not a host filesystem or persistent file. The working directory is exactly `/`; no host working directory or namespace is imported. Other calls, including non-NULL sendfile offsets and `execve`, return `ENOSYS`; there is no shell, native credential, signal, procfs, or general path support.

`uname` writes the Linux 390-byte structure as six NUL-padded 65-byte fields after it is fully built. The fixed supervisor-declared values are `Linux`, `absd`, `0.0.0-absd`, `ABSD Linux L2 development personality`, `x86_64`, and an empty domain name. `sysname` is Linux because this is the Linux syscall personality; the remaining values identify the development personality rather than claiming a host kernel release. These are not kernel-provided identity or host discovery. The pinned static-PIE musl BusyBox traces cover getcwd and writev in `pwd`, and writev plus snapshot lseek in `head -n 1`; no additional musl binary is introduced.

The full-output endpoint returns `sendfile=EINVAL`, uses a 64 KiB anonymous fallback, returns the 67-byte input, reports `ENOSPC` on fd 1, emits the exact 42-byte diagnostic, releases all 16 pages, and closes. Native event ledgers require each case's exact memory and I/O effects, including no mappings for `true` and no `brk`/anonymous mapping for ordinary `cat`.

`ChildRandom::next_child()` in the launcher is the only `AT_RANDOM` producer; the kernel contributes no entropy. Each child gets its own value, drawn before its publication: it requires CPUID RDRAND and two successful draws with at most ten tries each. An all-zero or all-one word (the known RDRAND fault that still reports success), a second word equal to the first, and a value equal to the previous child's are refused. The host suite injects repeated failure and stuck values and rejects constant-draw, unchecked-draw, and shared-value mutants. Two successful native boots must show different values; the default CPU refuses before publication. QEMU's RDRAND is host-emulated.

Every supervisor, ISO, manifest, and compressed evidence bundle carries the in-band restricted-input record through the actual producer. Direct userspace, external ISO, and durable ISO routes require it. Release consumers refuse marked or embedded inputs; these artifacts are private development evidence only.

## Initial stack and clean entry

`user/src/linux_stack.rs` writes argc, argv, the environment, auxv, `AT_RANDOM`, and `AT_EXECFN` into a declared 128 KiB stack. `user/src/linux_elf.rs` accepts bounded x86-64 static PIE with no interpreter or needed libraries, no text relocations, no W+X load, exact GNU build ID and baseline notes, and bounded in-load `DT_RELR`. The personality never performs relocations on the child's behalf; the unchanged child performs its own. `PT_DYNAMIC` must name the same bytes by file offset and by address inside one load, so the tags the launcher checks are the tags the child reads, and the program header table must be mapped by a load at the address equal to its file offset, which is what `AT_PHDR` assumes.

At first instruction, all GPRs are zero except RSP, RDX is zero, RFLAGS is `0x202`, DF is clear, x87 control is `0x037f`, MXCSR is `0x1f80`, and the declared thread pointer is installed. No mapping below `USER_REGION_BASE` is accepted. Sixteen descriptors fit; seventeen refuse before publication.

## Thread pointers

`SYS_THREAD_POINTER` (70) queries, sets, or reads the current native process's saved thread pointer. `SYS_SUPERVISED_THREAD_POINTER` (71) sets it for a blocked supervised child only with RIGHT_SUPERVISE_TP and the exact outstanding request id. Zero and canonical addresses inside the user envelope are accepted; other values refuse. The value is saved per task and restored through IA32_FS_BASE on x86-64. Native tasks that keep zero pay no added MSR write. AArch64 explicitly returns `ERROR_NOT_IMPLEMENTED` for this version.

The added default state measures `Process=15680` bytes and `ProcessTable=1011936` bytes. Any source change requires a fresh two-boot E24 census and `make init-headroom-check`; an older source digest is intentionally rejected.

## Development fixture

`make linux-l2-host-test` builds a small static-PIE assembly fixture, runs a Linux-oracle variant, and exercises the Rust record, ELF, stack, declaration, thread-pointer, virtual-root `getcwd`, snapshot `lseek`, checked `writev`, bulk-boundary, refusal-before-write, short-count, signal-mask, v3 reply, exact `utsname`, and production Console adapter tests. The adapter test drives 65,537 chunk-varying bytes through the real `Console::write_count` and syscall wrapper, checks every emitted byte and the bounded call sequence, and covers a real short write plus failure before and after progress. `make linux-l2-declared-test` additionally boots the external workload. The child self-relocates one `DT_RELR` word, checks entry registers/FPU state and stack contents, and sets/reads its thread pointer. The supervisor checks low-address and 17-descriptor refusal, incomplete and bad-load rollback, every allocation failure through first success, 9/16-descriptor success, supervised publication/duplication refusal, four supervised TP requests with FS-backed verification, exact frame return, and L1 controls.

The native `linux_l2_bulk` fixture checks two-iovec readv input, writable writev/readv/readback content, and an exact 65,537-byte console write on Linux. `make linux-l2-bulk-test` runs the same image through the v3 supervisor and requires the entire byte stream, both completion markers, and exact frame return; this guest is a candidate until its native run is recorded.

Observed in development on a build host with one CPU, 128 MiB RAM, and QEMU 8.2.2. That is not release qualification, general Linux compatibility, a public ABI promise, or proof of arbitrary ELF, thread, signal, mprotect, fork/exec, shell, filesystem, or SMP behavior.
