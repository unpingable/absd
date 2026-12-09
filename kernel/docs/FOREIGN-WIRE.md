# Foreign wire version 3

Status: demonstrated in development on x86-64, one CPU, QEMU 10.2.1 with KVM. Not release qualification. Compiled with the `linux-l1` kernel feature, where the foreign calls live; the guest fixture also needs `low-region`. Design source: the architecture lead's foreign-ABI contract memo (M2, sections 3 and 4) and steward ruling A6. Supervisor loss follows the memo's recommendation F4 under owner ruling D-F1.

Nothing here is a new mechanism. It is trap reflection to a user-space server, as in Mach exception ports, L4Linux and seL4 fault endpoints, with the server's reach expressed as rights on the child's process handle.

## What changes from version 2

Version 2 (landed with Linux L2) is still accepted, including the kernel ending it on Linux numbers 60 and 231. Under owner ruling D-F1, a version 2 child whose supervisor is lost now ends with the same recorded `supervisor-lost` cause as version 3 rather than receiving `ERROR_IO`. Version 3 is selected per child at admission and differs in five ways:

1. **Convention and tag instead of an operating system.** The kernel knows a *trap convention* (which instruction traps, which registers carry the call, which registers a reply may set) and nothing else. The *personality tag* is an opaque word the spawner chooses. Both are in every request and reply; the kernel compares a reply's with the child's for equality and never interprets the tag. Linux and FreeBSD on x86-64 are two tags on one convention.
2. **Every trap is forwarded.** The kernel interprets no call number.
3. **The reply carries the verdict:** resume after the trap, resume at a given user address, or end the child with a status. Exit is whatever the supervisor's personality says it is.
4. **The request carries the trap address and the next address**, a request kind and a reserved thread word.
5. **A child that cannot be served ends.** With no supervisor (no live parent holding the child with the foreign right) a version 3 child could never leave, because the kernel no longer knows an exit number. It is ended with a recorded cause instead of being resumed on a kernel-chosen value.

## Admission

A supervised declared image names its wire in the last word of BEGIN (`foreign_wire_version`): the value 2 is version 2; for version 3 the word is `3 | convention << 8 | tag << 32` with bits 16..32 zero (`ForeignSelector`). The tag is 32 bits at admission and a full word on the wire. A convention the kernel cannot run is refused at BEGIN, before a child exists. The convention and tag never change for the life of the incarnation.

| Convention | Id | Trap | Number, arguments | Reply may set |
|---|---|---|---|---|
| `CONVENTION_X64_SYSCALL_SYSV` | 1 | `SYSCALL` | RAX; RDI RSI RDX R10 R8 R9 | RAX (result 0), RDX (result 1), carry flag |
| `CONVENTION_A64_SVC0` | 2 | reserved; refused by every kernel today | | |

RCX and R11 are clobbered as `SYSCALL` defines. Every flag other than carry keeps the kernel's sanitised value (interrupts enabled, IOPL 0, no trap flag); a reply cannot name another flag.

## Records

All words are 64-bit little-endian. Vectors are pinned in `abi/src/foreign.rs` tests.

Request, 17 words (136 bytes), read with `SYS_FOREIGN_READ`:

| Word | Field |
|---|---|
| 0 | wire version, 3 |
| 1 | convention id |
| 2 | personality tag |
| 3, 4 | pid, incarnation |
| 5 | request id; never reused within an incarnation |
| 6 | kind: 1 trap. 2 (fault) and 3 (interrupted) are reserved and never sent |
| 7 | thread; reserved, zero |
| 8, 9 | user address of the trap instruction, and of the next instruction |
| 10 | number |
| 11..16 | six arguments |

Reply, 15 words and a 256-byte payload (376 bytes), sent with `SYS_FOREIGN_REPLY`:

| Word | Field |
|---|---|
| 0 | wire version, 3 |
| 1, 2 | convention id, personality tag; must equal the child's |
| 3, 4, 5 | pid, incarnation, request id; must equal the pending request's |
| 6 | verdict: 1 resume, 2 resume at `pc`, 3 end. 4 (end this thread) is reserved and refused |
| 7 | which registers the reply writes: bit 0 result 0, bit 1 result 1, bit 2 carry |
| 8, 9 | result 0, result 1 |
| 10 | carry, 0 or 1 |
| 11 | `pc` (verdict 2 only); must lie in the child's user region |
| 12 | status (verdict 3 only): an `i32`, sign-extended |
| 13, 14 | payload destination and length, as in version 2 |

A register the reply does not name keeps the value the child trapped with. The decoder refuses every field the verdict does not use (a value for an unnamed register, a `pc` on a plain resume, anything but the status on an end), every undefined bit, and trailing payload bytes, so an unused word can be given a meaning later without a new version. The reply call reads the record's own version word first: a version 2 record sent to a version 3 child, or the reverse, is refused, not misread.

A reply with a payload needs `RIGHT_SUPERVISE_MEMORY`, as in version 2. A refused reply changes nothing and leaves the request pending. The supervised memory, region and thread-pointer calls take a version 3 request id exactly as they take a version 2 one.

## Supervised copy (version 3 only)

A supervisor moves a call's bytes with `SYS_SUPERVISED_MEMORY` (77) operations 3 (child to supervisor) and 4 (supervisor to child), arguments (child handle, child address, record). The record is four words: operation, length (at most 64 KiB, `SUPERVISED_COPY_MAX_BYTES`), request id, supervisor buffer address (`absd_abi::foreign::SupervisedCopy`). It needs `RIGHT_SUPERVISE_MEMORY` and a version 3 child parked on exactly that request id (`ERROR_AGAIN` while it is not parked, `ERROR_STALE` for another id, `ERROR_INVALID` for a version 2 child or a malformed record). Both whole ranges are checked before any byte moves, so `ERROR_FAULT` means nothing was copied; then the kernel copies page by page between the two address spaces with no kernel buffer. The copy does not answer the request: the child stays parked until the reply. This is the conventional `process_vm_readv`/`process_vm_writev` arrangement, bounded per call; operations 1 and 2 (the 256-byte read and the write check) are unchanged.

## Outcomes

- **Resume.** Applied to the child's saved registers before it next runs.
- **Resume at the trap address.** The call is re-issued and arrives as a new request with a new id.
- **End.** The child ends as its own exit with that status (`USER EXIT`, `USER END CAUSE ... cause=self`); a bound child ends through the bound continuation. Holding the foreign right therefore lets a supervisor end its child with a status of its choosing. The supervisor is the parent, which holds the kill right over the same child by construction.
- **Supervisor lost, or no request id left.** For version 2 and 3, the kernel writes `FOREIGN END pid=N incarnation=M cause=supervisor-lost` and ends the child as killed, attributed to its parent in the existing kill records. Version 3 also uses `cause=request-ids-exhausted` when its counter is exhausted. The check runs before anything is scheduled, for a child parked on a request, one answered and waiting to run, and one returning from user mode, so such a child never runs again without a supervisor. Releasing a handle with the foreign right reconciles immediately, including the last handle drained by bound retirement, and a supervisor entering `Terminating` no longer counts as present. A bound end that newly latches an inherited foreign descendant writes its one loss record at that end intent. A published descendant also keeps its ordinary `BOUND END CAUSE ... cause=subtree` and `BOUND END TERMINAL` records: the foreign record describes the lost supervision, while the bound records describe retirement from the ancestor's subtree; neither replaces the other. A staged (unpublished) foreign descendant can receive the supervisor-lost record and then retires through the existing `SPAWN ABORTED` path instead. Thus close-then-kill and bound-end retirement preserve exactly one loss record for that incarnation. A stopped child is left until it is resumed or killed. Version 1 retains its separate `ERROR_IO` reconciliation. A version 3 request id is a 64-bit counter that never wraps.

## Limits

One convention, on the bootstrap processor only; foreign children are refused while user SMP is enabled, as before. Fault and interruption requests, threads and supervised register access are reserved fields and values, not behaviour. Version 1 (`SPAWN_LINUX`) retains its prior behavior; versions 1 and 2 keep the kernel's Linux numbers 1, 60 and 231. D-F1 changes only supervisor-loss handling for version 2, not its request/reply layout or other refusal behavior.

## Moving the Linux supervisor to version 3

The BusyBox and musl supervisors now declare with `ForeignSelector::v3(CONVENTION_X64_SYSCALL_SYSV, tag)`, read `ForeignRequestV3` through `absd_user::foreign::read`, and send register-only replies with `ForeignReplyV3::resume` and `ForeignReplyV3::end`. Their child bytes use request-matched supervised copies. The declared and transfer fixtures deliberately retain version 2 coverage; under D-F1 the transfer fixture expects `controller_loss=ended` and `controller_spin=ended` rather than `EIO` or a reaped spin.

## Evidence

- Host: `abi/src/foreign.rs` tests (exact layouts; every field a verdict does not use is refused; the reserved end-thread verdict is refused; selector packing). `src/foreign.rs` `tests::v3` (no number changes the kernel's action, for 0, 1, 4, 60, 231 and others; a well-formed reply under another tag or convention is refused; only named registers change; resume addresses outside the user region are refused; end changes nothing itself; ids are never reused; a child without a supervisor is doomed and not resumed; version 1 reconciliation does not touch a version 2 or 3 child; parked, runnable and running version 2 children end without an `EIO` reply; a supervised copy needs a version 3 child parked on that exact request). `src/arch/x86_64/linux_syscall.rs` (a reply changes only RAX, RDX, carry and the resume address).
- Guest: `make foreign-v3-test` boots `user/src/bin/foreign_v3.rs`. A low-base child with tag `0x42534446` issues numbers 4, 60, 231 and 1; the supervisor checks each request field, sends twelve wrong replies that must be refused (other tag, the Linux tag, other convention, stale ids, an undefined register bit, a carry value other than 0 or 1, the end-thread verdict, resume addresses in the kernel alias, the null guard and the ordinary region, and a version 2 record), then checks carry clear and set, RDX written and kept, a restart, and an end with status 42. A second child loses its supervisor while parked and is ended by the kernel; frames return exactly.
- Guest inherited bound: `make foreign-bound-test` boots `user/src/bin/foreign_bound.rs`. The outer workload starts its own image as a parent-bound root; that root publishes a v3 child, prints its exact pid and incarnation while it is parked, and exits without replying. `scripts/check-foreign-bound-serial.py` requires exactly one supervisor-lost record for that identity, one matching subtree cause, and one matching killed terminal record. The expected console output is regex mode because the identities are assigned at run time.
