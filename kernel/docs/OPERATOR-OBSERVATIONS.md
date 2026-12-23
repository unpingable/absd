# Operator observations (experimental development profile)

`ps -A` and `interfaces` query the kernel directly, through an explicit inherited
read-only Diagnostics capability. They need neither the SSH
network owner nor a working file server to acquire their observations.
Starting a filesystem executable still needs its executable bytes. A local
maintenance view is composed separately; this slice does not install a
network-independent or storage-independent launcher.

Experimental syscall `0x7fc1(handle, address, query)` writes a 256-byte
little-endian record, version 1. A zero handle resolves an existing read-only Diagnostics capability; a
nonzero handle must name that exact live capability. Only root init may use
its physical Console as a maintenance fallback for the older queries.
The separate frame-peak query requires Diagnostics READ even for root init. Init mints diagnostic read
authority and explicitly delegates it through startup role 20; ordinary
children cannot mint it, steal input or write to the physical console. No mutation,
process-control, raw memory, device or network transmit authority is granted.
This is branch-local engineering, not a supported-ABI promotion.

On x86-64 the bootstrap CPU performs device queries (256 and 512 through
767). Other CPUs check the grant and defer the request in the issuing
process until it leaves its CPU. The bootstrap CPU checks the grant and
destination again before taking a fresh sample. A stopped process cannot
receive a completion. The ordinary timed wait returns ERROR_TIMEOUT (-110)
if the deadline passes before service. Wait code 7 covers NIC receives and
observations. No extra device rights or permanent CPU pinning are needed.
The immediate handler still declines direct device access from other CPUs.
The host dispatch fixture executes the real syscall body and grant helpers
with controlled CPU, memory and device boundaries. Its scope excludes real
page-table validation, hardware and scheduler execution.

Queries 0 through 63 read process table positions in the current 64-slot profile.
Readers obtain the bound from capacity query 257; query 256 remains NIC status. Words are version, kind=1,
capture ticks, position, PID, parent PID, image index, state, wait kind, handle
count, signed exit code, fault vector, CPU owner claim or UINT64_MAX, CPU claim
epoch, and spawn permission. Words 15..=19 are the parent-declared display
label (length, then 32 zero-padded bytes; zero when the parent sent none; see
PROCESS-STARTUP.md "Display labels"). It is a label the parent chose, not the
image's identity, and readers show it beside the image index, never in place of
it. It is visible to every Diagnostics reader, across sessions, as the rest of the
record is (owner decision 2026-11-16); it adds no query or right.
`OBSERVE_DISPLAY_LABELS` in `src/observation.rs` withholds it (all zero). The version stays 1: these words
were zero, and earlier readers ignore them. Word 20 is the row's incarnation
and words 21 and 22 are its bound root's pid and incarnation (the row's own
for a root), both zero for an unbound process (see "Incarnations and
binding" below). They were zero before, so the version stays 1 and earlier
readers ignore them; word 20 is zero only from a kernel that does not report
it, since incarnation 0 is never issued. They are visible to the same
Diagnostics readers as the rest of the row and add no query or right.
Word 31 contains process attribute bits. Bit 0 is
`u64::from(process.execute_memory)`: whether the process holds the spawn-time
runtime executable-memory grant. All other attribute bits are zero in this
build. Words 23–30 and the remaining bytes after word 31 are zero. These words
were zero before, so the version stays 1 and earlier readers ignore them. No command arguments,
fault addresses, kernel pointers or private buffers are exposed. A PID published
after `PROCESS RECORDS READY` is never reused in the boot (record contract 4;
the kernel's self-test processes before that line are gone before any reader
exists). An unpublished row's PID is not an identity:
an aborted construction gives its PID back, and the next spawn can publish a
different process under it with a new incarnation. A reader that keeps rows
across samples joins a retained row with a later row only when pid and word 20
both match (clause 12), never by PID alone. (A Created child killed through
its bound root is reaped without its PID being handed back, so only the abort
path reuses a PID, but readers must not rely on which path ended it.) A
version-1 reader that joins by PID alone gets none of this protection: the
version did not change, so the kernel cannot refuse such a reader. Each row is sampled separately, so a list is not an
atomic census. Running and runnable are distinct; waiting names the actual
wait class. CPU percentages and process memory are unavailable.

Process state tag 8 is `terminating`: kernel-owned parent-bound subtree
retirement is pending. It is live for ownership and accounting, cannot be
dispatched or woken, and is not a terminal outcome. A CPU claim may still
be departing; the tag does not establish CPU quiescence or file-effect
settlement. This extends the version-1 state enumeration without changing
record layout. Older readers may display `unknown`; unknown never proves
termination, reclaimed capacity or safe channel reuse.

### Spawn and end records (kernel log)

Each record is one whole kernel log line, matched in full:

- `SPAWN OK pid=N parent=N program=NAME`: the child was published (it could run).
  `NAME` is the catalog name (ASCII graphic characters, no space, at most 64
  bytes; any other byte is written as `?`), or `image` for a process started
  from an image.
- `USER EXIT pid=N status=S`: the process ended by its own exit, with status S.
- `USER KILLED pid=N by=N`: the process was killed by pid `by`.
- `FAULT1 pid=N kind=K access=A user=1 address=0xA`: the kernel's
  architecture-normalized view of the fault, written right before that
  fault's `USER FAULT`, exactly when that `USER FAULT` is written. `K` is one
  of `translation`, `permission`, `alignment`, `undefined`,
  `floating-point`, `other`; `A` is `read`, `write`, `execute` or `none`;
  `user` is always 1; the address is 16 lowercase hex digits. Its
  incarnation is its pid's (clause 12), as for its `USER FAULT`. The kernel
  wrote this same text before, outside the record set; the N1 review
  (kimi-n1-c2f8832a) found that, and it is now a defined form.
- `USER FAULT pid=N vector=V address=0xA error=0xE`: the process ended on a
  fault (`USER FAULT PC pid=N pc=0xP` follows in the builder profile).
- `BOUND END TERMINAL pid=N outcome=exited|faulted|killed`: a published
  member of a parent-bound subtree ended. For a killed member, its
  `USER KILLED pid=N by=N` (by its parent) comes immediately before it.
- `SPAWN BINDING pid=N incarnation=I root=none` or
  `SPAWN BINDING pid=N incarnation=I root=R root_incarnation=J`: written
  right after every `SPAWN OK` and every `SPAWN ABORTED`, for the same
  child. `I` is the incarnation the kernel issued when it claimed that pid;
  `R`/`J` are the pid and incarnation of the account root the child is
  bound to (its own for a root, which is a child spawned with
  `SPAWN_PARENT_BOUND_V1`), or `none` for an unbound child. Binding is fixed
  at claim and never changes. It is in the kernel log only: the default
  console (COM1 and the screen) does not carry it, so a boot's console
  shows no `SPAWN BINDING` lines. No boot option puts it back there; read
  it with `dmesg` or the `dmesg --frames` export.
- `BOUND END CAUSE pid=N incarnation=I cause=C`: why a process's end went
  through the bound continuation, written with its other end records, before
  its `BOUND END TERMINAL` (after its `USER KILLED` when it was killed). `C`
  is one of a closed set:
  - `self`: its own exit or fault;
  - `kill by=P by_incarnation=Q`: an authorized kill by `P`. The kernel
    accepts a kill only from the target's parent, so `P` is its parent;
  - `subtree origin=O origin_incarnation=Q`: the end of `O` ended the bound
    subtree the process was in. `O` is a bound ancestor, or the unbound
    parent of its bound root;
  - `unknown`: the kernel did not establish one (not written by the paths
    in this kernel; a reader must accept it).
  `USER KILLED pid=N by=N` names the member's parent whatever the cause; the
  cause is this record's.
- `USER END CAUSE pid=N incarnation=I cause=self` or
  `USER END CAUSE pid=N incarnation=I cause=kill by=P by_incarnation=Q`:
  the cause of an end outside the bound continuation, written right after
  that end's `USER EXIT`, `USER FAULT` (and its `USER FAULT PC`) or
  `USER KILLED`. `self` is its own exit or fault; `kill` names the killer,
  its parent, by pid and incarnation.
- `SPAWN ABORTED pid=N parent=N program=NAME reason=WORD` (#231): a child
  that never published was retired. Process listings show such a child as
  state 1, `starting`. `WORD` is one of a closed set:
  - `bound-end`: its spawner's bound subtree ended;
  - `drained`: its spawner had ended when the staged child was discarded;
  - `abandoned`: the spawn sequence ended without publication (an error, a
    refusal while the kernel was still constructing it, a refusal at commit,
    or the spawner's explicit abort).

Every claimed pid ends with exactly one `SPAWN OK` or `SPAWN ABORTED`, whether
or not a listing ever showed it. A never-published child never gets a
`BOUND END TERMINAL`. The outcome set of `BOUND END TERMINAL` does not include
it, because the process never ran. A pid's records belong to one generation:
an abort may hand the newest pid back, so a later `SPAWN OK pid=N` after
`SPAWN ABORTED pid=N` starts a new process: a pid's records are read in that
pid's own order.

`SPAWN ABORTED` is written only after the child's handles and frames are
returned, the same point as `BOUND END TERMINAL`. Its FSD account may still be
closing: account retirement completes separately, so the record does not say
the account has settled.

#### Record contract

What these records mean, stated as outcomes. The tests in
`src/kernel_record_tests.rs` and the record-contract tests in
`src/session_retirement_tests.rs` assert these outcomes, not the mechanism
that provides them.

Three things about a termination are kept apart (owner decision
2026-11-20), and no record makes one stand for another:
- **Subject**: the process that terminated, named by the record's `pid=`
  and, in its cause record, its incarnation. Every end, cause and terminal
  record describes its subject only.
- **Cause**: why the subject ended: its own exit or fault (`self`), an
  authorized kill (`kill by=`), or bound-subtree containment
  (`subtree origin=`). Only a process whose own `SPAWN BINDING` names a
  root can have the containment cause or a `BOUND END TERMINAL`.
- **Recipient**: who learns of it. The kernel log has no recipient: any
  holder of the Diagnostics read right reads every record. Its direct
  parent also receives the subject's outcome from the kernel, through
  `wait` (and a kill's stop fence), whether or not that parent is bound.

So an unbound parent receives its bound child's termination (the child's
`BOUND END CAUSE` and `BOUND END TERMINAL` name the child as subject, and
the parent can reap the child's outcome) without becoming a member of the
child's subtree, and the parent's own end is recorded as an unbound end
(clause 5). The host test
`a_parent_receives_its_bound_childs_end_and_its_own_end_stays_unbound` pins
both in one run.

1. **One end outcome.** Each process has exactly one end outcome: the first
   end latched for it (an exit, a kill, a fault, or its bound subtree's end).
   A later end never replaces it. Its terminal record reports that outcome.
   `USER EXIT` is written only for a process whose outcome is `exited`, with
   that status, and `USER FAULT` only for one whose outcome is `faulted`,
   with those fields: a process killed first and faulting afterwards keeps
   `killed` and gets no `USER FAULT` (U3). A later end of any kind (a
   second fault, an exit after a fault) changes nothing and writes nothing;
   the first end's fields, PC and crash record stay.
2. **Whole records, in each process's own order.** Each SPAWN, USER and BOUND
   record is one whole line. A process's own records follow its transitions:
   its spawn record, then its `SPAWN BINDING`, then its exit, kill or fault
   record (`FAULT1` right before its `USER FAULT`), then its cause record (`USER END CAUSE` or `BOUND END CAUSE`),
   then its terminal record. The
   `SPAWN BINDING` is the next record of that pid after its spawn record,
   and the `BOUND END CAUSE` the one right before its terminal. No end record
   is written before that process has ended.
3. **Cross-process order only where a consumer needs it.**
   Here and below, "follows", "before" and "after" between records mean
   kernel-log sequence order, which is commit order (docs/KERNEL-LOG.md).
   - A child's spawn record (`SPAWN OK` or `SPAWN ABORTED`) follows its
     parent's `SPAWN OK`.
   - A root's terminal record follows the terminal or abort record of every
     one of its bound descendants.

These clauses describe the x86_64 kernel. The aarch64 kernel (`arm_main`)
writes none of these records.

4. **Published pids are not reused (U2).** A pid that appears in a
   `SPAWN OK` after the boot's `PROCESS RECORDS READY` line is never claimed
   again in that boot. In builds with `spawn-exhaustion-probe`, the kernel
   first runs its construction probe and publishes one probe process
   (`SPAWN OK pid=1 parent=0 program=init`), ends it with no end record, and
   hands its pid back so the real init is pid 1. The `test-init` and
   `smp-user-test` qualification builds include the feature. An ordinary
   build starts its first process after `PROCESS RECORDS READY`. Under the
   `smp-user-startup`
   self-test option its startup actors are likewise published, run and
   retired, with their pids handed back, before that line (or the boot ends
   inside that self-test and never writes it). So pids published
   before `PROCESS RECORDS READY` may appear again; the promise starts there.
   A pid that only ever appeared in `SPAWN ABORTED` may be handed back and
   reused at any time.
5. **Which processes get a terminal record (U4, amended by binding-observe).**
   From `PROCESS RECORDS READY` on (the construction probe before it ends with
   no end record at all), every published process whose `SPAWN BINDING`
   names a root (the root spawned with `SPAWN_PARENT_BOUND_V1`, and every
   descendant it binds) gets exactly one `BOUND END TERMINAL`, after its own
   exit, kill or fault record and its `BOUND END CAUSE`. A process whose
   binding is `root=none` gets none: its `USER EXIT`, `USER KILLED` or
   `USER FAULT` and its `USER END CAUSE` are its last records. In
   particular, an unbound parent of a bound root gets no
   `BOUND END TERMINAL` for its own end, even when it ends still holding the
   root's record; its end does end that root's subtree, and the root and its
   members record `cause=subtree origin=` the parent. A bound root's
   termination remains observable to its direct parent, including an
   unbound parent. Binding does not confer membership, supervision or
   termination authority over the bound subtree.

   What the log does **not** settle, and a reader must report as
   INDETERMINATE rather than as complete:
   - a process whose `SPAWN BINDING` is not in what the reader holds
     (before its window, overwritten in the ring, or lost): its binding, and
     so whether a terminal is owed, is unknown;
   - a bound process with an end record and no terminal yet: pending, not
     complete, until its terminal appears;
   - anything the window's reads cannot show is complete (missing
     sequences, overwritten or damaged entries, a different boot).
6. **The record set is closed (U5).** A lifecycle record is a kernel-log
   entry written by the kernel's own serial writer (the `inferred` flag),
   neither truncated, partial nor damaged, whose source is the record's
   first word (`SPAWN`, `USER`, `BOUND` or `FAULT1`) and whose text
   full-matches exactly one of the eleven forms listed above (`SPAWN OK`,
   `SPAWN ABORTED`, `SPAWN BINDING`, `FAULT1`, `USER EXIT`, `USER KILLED`,
   `USER FAULT`, `USER FAULT PC`, `USER END CAUSE`, `BOUND END CAUSE`,
   `BOUND END TERMINAL`, each followed by ` pid=N` and the fields shown).
   No other kernel line matches any of them. `SPAWN BINDING`,
   `USER END CAUSE` and `BOUND END CAUSE` were added by binding-observe, and
   `FAULT1` was defined by it (its text is unchanged); the other seven are
   byte for byte as before. Every retained seven-form record therefore reads
   as before, and a reader must skip the forms it does not know (none opens
   like one of the seven). The window is not the same: the ring holds 128
   entries, and the added records take ring space, so older records are
   overwritten sooner than before. That loss is visible as a sequence gap
   (a read starting past the requested sequence, `dmesg`'s "lost N
   overwritten records") and through the ring end a reader records, never
   silently, but a reader that could hold a window before may now hold a
   shorter one.

   The only other kernel source strings that begin with these words are not
   lifecycle records, and this is the complete list (boot self-test lines, a
   scheduler diagnostic, an `e24-init-census` label, and assertion text that
   reaches only the fatal path, source `fatal`, never a record source):
   <!-- non-record-lines -->
   - `SPAWN` (census label, `e24-init-census` builds)
   - `SPAWN ABORTED before its parent's SPAWN OK` (assertion)
   - `SPAWN ABORTED with live handles` (assertion)
   - `SPAWN ABORTED with owned frames` (assertion)
   - `SPAWN BOUNDED OK` (self-test)
   - `SPAWN EXHAUSTION FAILED at quota +` (self-test, then a number)
   - `SPAWN EXHAUSTION FAILED: never succeeded` (self-test)
   - `SPAWN EXHAUSTION FAILED: success not reclaimed` (self-test)
   - `SPAWN EXHAUSTION OK` (qualification self-test)
   - `SPAWN EXHAUSTION frames_per_process=` (self-test, then numbers)
   - `SPAWN OK` (self-test, the whole line)
   - `USER MEMORY VALIDATION OK` (self-test)
   - `USER PREEMPT pid=` (scheduler diagnostic, `… -> pid=…`)
   - `USER PREEMPTION OK` (self-test)
   - `USER PROCESS SUITE FAILED` (self-test)
   - `USER PROCESSES OK` (self-test)
   - `USER SCHEDULER OK` (self-test)
   <!-- /non-record-lines -->

   A host test
   (`every_kernel_line_in_the_record_namespace_is_a_record_form_or_listed`)
   scans every non-test kernel source string that opens with these words,
   including the builders and parser in `src/kernel_record.rs` (which may
   hold only the eleven forms' kind names and `KIND pid=` openings), fails
   on any other, and requires this list to equal its own entry for entry. A service's
   log entry can hold any text but never that identity: its source is
   `service.*` and it is not `inferred`. Records are read from the kernel
   log: the raw console stream also carries every process's own console
   output, which can contain any text, while a process manages the
   console the kernel's lines are not on it at all, and `SPAWN BINDING` is
   never on it. How `dmesg` and `logs`
   frame an entry around its text (sequence, `ticks=`, level, source, flag
   words such as `inferred`) is the tools' presentation and is **not**
   promised; the promise is the entry's identity and text above.
7. **`USER FAULT PC` (U6).** Only in the builder profile. There, every
   `USER FAULT` is followed by exactly one `USER FAULT PC` for the same pid,
   before any other record of that pid. No other profile writes it.

8. **`PROCESS RECORDS READY` comes before every other spawn record (K2).**
   In the x86_64 kernel's log, the boot's `PROCESS RECORDS READY` line comes
   before every `SPAWN OK` and `SPAWN ABORTED` record, except those of the
   processes the kernel publishes for its own self-tests first: the
   construction probe, and the `smp-user-startup` actors (clause 4). Until
   the line is written, the boot has published nothing besides those named
   self-test processes. Older kernels used `SPAWN EXHAUSTION OK` for
   this boundary. The qualification build still emits that line after a
   successful probe.
9. **The kernel's own children after that line (H21).** In the x86_64
   kernel, from `PROCESS RECORDS READY` on, a production boot has exactly one record with
   `parent=0`: root init, `SPAWN OK pid=1 parent=0 program=init`. Only
   qualification boot modes add others, and each needs its own boot word:
   - `smp-user-test` publishes `program=smp-user` (pid 1) in init's place;
   - `smp-user-pressure` adds `program=smp-user` fixture processes;
   - `smp-lifecycle` (test-init builds only) adds one `program=sleeper`.

   No other `parent=0` record is written. Processes whose parent has ended
   are not re-recorded. Their `SPAWN OK` keeps the parent it was written
   with.
10. **A process runs only after its `SPAWN OK` (K3).** In the x86_64
    kernel, no CPU starts a published process before its `SPAWN OK` record
    is committed. So anything the process itself does is visible only after
    that record: its syscalls, its records and its console output. A process
    listing is a different matter. It can show a process the kernel is
    still constructing as state 1 (`starting`) before any spawn record, so
    a listing row is **not** promised to follow `SPAWN OK`.

11. **Causes and kill attribution (binding-observe).** In the x86_64
    kernel, from `PROCESS RECORDS READY` on, every published process whose end
    is recorded gets exactly one cause record, naming its incarnation:
    `BOUND END CAUSE` when its binding names a root, `USER END CAUSE` when
    it is `root=none` (including an unbound parent that ended holding a
    bound root's record, clause 5). Both name the process's incarnation. A kill is accepted only
    from the target's own parent (`ERROR_NO_CHILD` otherwise), so every
    `cause=kill by=P by_incarnation=Q` names the parent, and a process
    cannot be killed in another's name. Excluded: a kill of an unbound
    process that is running on another CPU when it is requested (SMP). Its
    end is published by the departed-stop path, which writes no `USER KILLED`
    and no cause record. This is a documented exception, an open owner
    question, not an implied completeness: such an end is INDETERMINATE to
    a reader, never complete. It ends on three kernel-binary paths
    (`finish_departed_stop`, the BSP stop fence, `bsp_pagefault_stop_guard`)
    that share no host-tested table operation, and SMP fixtures request
    stops too, so the requester is not known there. Recording it needs the
    killer stored at request time and native SMP evidence.
12. **Incarnations (binding-observe).** The kernel issues each claimed
    process an incarnation from a boot-wide counter that only moves
    forward: a pid handed back by an abort or by a self-test is claimed
    again with a new incarnation, and incarnation 0 is never issued (a
    record or row that carries 0 means "not known"). A process's
    incarnation is in its `SPAWN BINDING`, in its cause record, and in word 20 of its process
    row, so a row (including a `starting` one, whose pid may yet be handed
    back) and a record identify the same process only when pid and
    incarnation both match. Every identity a binding or cause record names
    (the process, its root, a killer, an origin) is such a pair. Records
    that carry a pid alone (`SPAWN OK`, `USER …`, `BOUND END TERMINAL`)
    belong to the incarnation of that pid's latest `SPAWN BINDING` before
    them; under clause 4 a published pid has only one after
    `PROCESS RECORDS READY`.

13. **Who can write which entry (source attribution).** Lifecycle records
    are `inferred` entries, and only the kernel's own serial writer makes
    those. No process writes the ring directly: a process's console output
    goes to the display, not into the kernel log. Service entries
    (`service.sshd`, `service.fsd`, `service.logd`) are appended only by
    root init (`syscall_service_append` refuses any other caller), with
    flags 0, so they are never `inferred` and never a lifecycle record. The
    kernel checks only that the service code is one of the three; it does
    **not** stamp the source or the `pid=` prefix from the identity of the
    process that produced the text. Those are init's relay label. So a
    service cannot write under another service's name by itself, but the
    source and `pid=` of a service entry are attested by init, not by the
    kernel. A reader that needs producer-attested service entries has no
    kernel guarantee for them.

The kernel log is **not** promised to be a total order of kernel events.
Records of unrelated processes may be read in any relative order, and a
`USER FAULT PC` is promised to follow its `USER FAULT` among that process's
records, not to be the next line of the whole log.

Positive vectors: `tests/fixtures/record-binding-vectors.txt` holds the
record sequences the contract tests produce, scenario by scenario, and
`tests/fixtures/record-contract-vectors.txt` the same sequences with
`SPAWN BINDING`, `USER END CAUSE` and `BOUND END CAUSE` left out (the seven earlier forms,
byte for byte as before this amendment); the test
`record_contract_vectors_match_the_shared_file` regenerates and compares
both.
They are generated on the host by the production `ProcessTable` operations
and record writers, driven the way the kernel paths drive them; they are not
captured from a running kernel's log.

How it is enforced today (informative, not contract; it may change without
changing the outcomes above):
- One kernel lock serializes the record writers, and the serial writer
  asserts lock ownership.
- Each record is formatted complete (`src/kernel_record.rs`) and handed to
  the serial writer in one call.
- The first latched end is kept (`ProcessTable::begin_bound_end` skips an
  entry that already has one, and `latch_exit` refuses a second end). The
  exit arm applies `ProcessTable::exit`, which fixes `exited` only when no
  end is latched and returns the `USER EXIT` line only for that outcome.
  A process with a stop requested is also turned away at syscall dispatch
  before it reaches the exit arm.
- A bound member's end records are produced and written together, kill
  first (`kernel_record::write_bound_end`, the terminal continuation's only
  writer of them). A fault's records likewise (`kernel_record::write_user_fault`),
  written only when `ProcessTable::fault` finds the fault is the outcome.
- Pids come from a counter that moves back only through
  `ProcessTable::unclaim` of a never-published entry, the construction probe
  (`sched::exhaustion_test`), and the `smp-user-startup` actors
  (`smp_startup::finish`, which rewinds before it returns, and
  `smp_startup::finish_multicore`, which rewinds and then ends the boot).
  `kernel_main` calls the enabled self-tests before it writes `PROCESS RECORDS READY`.
- The exit and fault paths read whether the process has any end latched
  before the bound end can latch theirs, and `ProcessTable::exit` /
  `ProcessTable::fault` change and record nothing for a later end.
- A child publishes only after its parent has (`ProcessTable::can_publish`).
  The only claim site is a spawn made by the running parent or by the
  kernel itself, so a child is never claimed under an unpublished parent;
  every `SPAWN ABORTED` path also refuses to write one before the parent's
  `SPAWN OK` (`ProcessTable::parent_published`, asserted in
  `refuse_construction`, the bound-end continuation and the abort writer).
- A root publishes its end only when no bound child record remains
  (`ProcessTable::publish_bound_end`).
- `ProcessTable::claim_admitted` issues the incarnation; only it moves the
  counter, and `rewind_newest_pid` does not touch it. `claim_with_binding`
  copies the root's incarnation with its pid into each member.
- `ProcessTable::exit` and `ProcessTable::fault` return the `USER END CAUSE`
  for every recorded end of an unbound process (`bound_account` zero);
  `kernel_record::write_bound_end` writes nothing bound for an unbound
  process the continuation retires (a parent that held a bound root's
  record): a kill gets `USER KILLED` and `USER END CAUSE` there, an exit or
  fault already wrote its records; the exit arm and the
  fault path write it after the end records. `syscall_kill`'s local path
  writes `USER KILLED` and its cause through
  `kernel_record::write_unbound_kill`. `console_write` uses
  `display_byte_out` only.
- `ProcessTable::begin_bound_end` fixes the cause in the same operation that
  latches the end, and only for entries it latches: the target gets `self`
  (exit, fault) or `kill` by its parent; each newly sealed descendant gets
  `subtree` with the target as origin. `syscall_kill` refuses a target that
  is not the caller's child before either bound-end call, which is what
  makes the parent the killer.
- `activate_spawn` writes `SPAWN BINDING` right after `SPAWN OK`, before the
  child becomes runnable; `write_spawn_aborted`, the one `SPAWN ABORTED`
  writer, writes it right after that record. Both write it with
  `serial::log_only`, the serial writer's kernel-log path without COM1, the
  screen or the console digest; the entry is the same `inferred` one
  `serial::write` makes (`scripts/test-serial-tx.py`, case
  `record-log-only`). `kernel_record::write_bound_end`
  writes `BOUND END CAUSE` between the kill and the terminal.
- Every ring commit outside the fatal paths holds the kernel lock, so
  lifecycle records do not contend for the ring.
- `kernel_main` writes `PROCESS RECORDS READY` after any enabled startup
  self-tests and before its first ordinary spawn call.
- `activate_spawn` runs `spawn_transition::publish`, which commits the
  child's `SPAWN OK` before it moves the child from Created to Runnable;
  `abort_spawn` runs `spawn_transition::abort`. The host tests drive those
  same functions. Only that move makes a child selectable, so the
  order is local to the function and does not depend on the kernel lock.
- The source checks in `scripts/test-record-contract.py` for clauses 8 to 10
  are regression guards, not proofs. They pin today's literal call sites:
  the spawn calls in `kernel_main`, every `spawn_with` call with
  `KERNEL_PARENT`, and the order inside `activate_spawn`. A spawn reached
  through an alias, a helper or a macro would not be seen.

Query 256 captures the selected NIC: words version, kind=2, start ticks,
driver (1=e1000, 2=i219, 3=rtl8125), initialized, disabled, carrier, reserved,
packed PCI address, end ticks. Reserved word 7 is UINT64_MAX. Bytes 80 through 85
hold its MAC. PCI/MAC identity comes from the boot probe; driver state and
counters use the current driver info sample. Words 11 through 16 hold RX
delivered/refused/missed and TX completed/refused/errors when the sample is
available. An unknown disabled field marks an unavailable sample; counter
words then contain unused zero placeholders, which consumers report as unknown.
Words 17 and 18 are UINT64_MAX until speed and duplex are established.
Carrier is unknown after a failed read or disable, never an older UP value.
Readout uses the existing driver's info method, which can detect and settle
a device fault; it cannot clear quarantine or reprobe the device.

Queries 512 through 767 enumerate Ethernet-class PCI functions by position.
Words version, kind=3, ticks, position, packed PCI address, vendor, device,
selected, revision are followed by zeroes. Enumeration uses configuration
reads only and grants no DMA or admission. A physical jack's position is
unknown until an operator observes its mapping; PCI order is insufficient.
An absent position returns -2. Packed addresses are bus<<8 | device<<3 |
function. Unknown is UINT64_MAX, never zero substituted for a failed read.

`interfaces` supplies current device observations. `net-status` separately
supplies the SSH owner's boot/recovery-bound retained address/route sample.
The latter is historical evidence with an explicit age, not current owner
liveness or peer reachability. Use a real exchange to establish reachability.

The accepted the test machine RTL8125 driver is preserved byte for byte by this slice.
Its existing containment and receive behavior remains attached to that
accepted source and evidence. This slice adds readout, without importing an
older driver implementation or establishing new physical results. Cable
reconnection does not clear device quarantine.

The kernel's pure encoders and the real platform runtime/CLI consumers share
`tests/fixtures/observation-*-v1.hex` vectors for process, selected NIC,
unavailable NIC, and selected/inactive PCI-candidate records. The platform
host checks compile actual ps/interfaces against a controlled transport;
the kernel checks its actual encoders. These establish layout correspondence,
not device correctness, syscall authority or coherent whole-machine snapshots.
The separate grant/handle tests and exact-pair guest checks cover their own
scope. Claude git-0a owns candidate acceptance.

Replacement constraints: process PIDs and NIC selection are boot-local, and
observation records contain no transferable authority. A replacement kernel
would need an explicit versioned conversion of diagnostic and selection
state plus separately established device quiescence and authority transfer.
These snapshots do not implement or prove live replacement or rollback.

## Authority event and summary records

Authority queries use `page << 48 | (768 + 32 * target_pid + ordinal)`. The
target PID is nonzero and at most 2^43 - 25, so the low 48 bits hold it.
Ordinal 0 returns a summary, on page 0 only. Ordinals 1 through 16 return
the retained events of one page, oldest first, for that target. Page 0 is the newest 16 events and is the query word
and answer of the first schema 1 kernels unchanged; page `p` (up to 4095)
holds the 16 events before those of page `p - 1`, so the complete retained
answer is read by taking pages from 0 until one holds fewer than 16 events
and putting older pages in front. Pages count back from the newest event: a
new matching event changes the summary's latest sequence, and an overwrite
only removes the oldest events of the oldest page. Other query encodings
(ordinals 17 to 31, a summary on another page, page 4096 or above) return
`ERROR_INVALID`. A query requires Diagnostics READ and either targets the
caller or requires the caller's Process WAIT handle for exactly that live
target. The physical Console fallback is not accepted for these queries.
Authorization precedes ring lookup, so a refusal does not disclose whether a
target or event existed.

Every record is 256 bytes with little-endian u64 words, schema 1, and zeroed
reserved bytes. A summary has frame kind 2: target PID, latest retained
matching sequence, global ring drop count, and producer completeness
(`1` only when the global drop count is zero). Latest is zero when no matching
event remains, including after complete target-history overwrite. The drop
count remains visible in that case. Producer completeness alone is not a
consumer's proof of a complete selected window.

Word 6 of a summary is the target incarnation's end: 1 once it is terminal
(exited, faulted or killed) and its handle table is drained, else 0. Every
end-of-incarnation closure is recorded while that table drains, and no event
names an ended incarnation afterwards (only a delegation carries a related
PID, and an ended process receives none), so an answer read with `ended = 1`
and an unchanged latest sequence is the incarnation's whole answer. The value
comes from the process table at query time, not from the ring, so it cannot
be overwritten or refused. Word 7 is the answer floor: the ring's next
sequence when the incarnation was claimed. No event of the incarnation has a
lower sequence, and overwrite removes sequences from 1 upward, so a drop
count below the floor proves that the incarnation's oldest event is still
retained; a drop count at or above it proves nothing about the start. That
proof holds only while the drop count counts evictions: after the exhaustion
latch a refused event raises it without evicting the lowest sequence, so an
exhausted ring reports floor zero for every target. Otherwise the floor is
never zero for a claimed incarnation; zero means a kernel that does not
report it, or an exhausted ring. Both words are facts, not judgments; a consumer decides
completeness and settlement from them. The consumer's decoder (utils
`authpath`) rejects word 6 above 1, any nonzero word from 8 on, and a floor
above a nonzero latest sequence; it treats a retained event below the floor
as a contradiction (incomplete). The kernel's own decoder, used by its tests,
does not check the floor bound.

An event has frame kind 1. Words 2 through 7 are sequence, drop count, ticks,
subject PID, parent PID, and related PID. Words 8 through 11 are provider,
lineage kind, operation, and object kind. Word 12 is object generation or
UINT64_MAX. Words 13 and 14 are source and effective handles. Word 15 packs
required, source, requested, and effective rights: bytes 0 through 3 hold
the low byte of each (rights bits 0-7) and bytes 4 through 7 the high byte
of each (rights bits 8-15), in the same order. No traced object admits a
right above bit 7 yet, so bytes 4 through 7 are zero in every frame the
kernel writes today. Words
16 through 18 are decision, reason, and component-reported outcome. Word 19 is
the observed lineage edge sequence or zero. Bytes 160 through 175 hold the
16-byte boot identity. The remaining words are reserved and zero.

Lineage edges and query answers belong to one process incarnation. A PID is
not an incarnation: a spawn refused or aborted before publication gives its
PID back to the next claim, and handle values are seeded from the PID, so a
successor can hold the same PID and the same handle values as an ended
predecessor. The kernel issues every claim an incarnation number from a
boot-wide counter that never moves back. Word 19 links a check or revocation
only to a delegation or attenuation that issued the same handle to the same
incarnation as the event's subject, and a query for a PID answers, in both
events and summary, only for the incarnation that currently holds it. Events
of an ended incarnation are not disclosed under its reused PID. A PID is
given back only for a child that was never published; it never ran and no
other process holds its WAIT handle, so the incarnation behind a PID cannot
change while any caller can query it, and a multi-read capture of one PID
(such as `authpath inspect`) observes exactly one incarnation. Edges match
PID, incarnation and handle value together, so handle values that coincide
across tables (a table that issues 2^24 handles reaches the next PID's tag
seed) cannot link events of different processes. Within one incarnation a handle
value can repeat once its table's tag cycle reissues it, so an edge is the
newest delegation or attenuation, by sequence, that issued the value to that
incarnation: a revocation newer than it closes it, and a later reissue opens
a new edge that an older revocation cannot hide. The ring is circular, so
every such lookup runs newest first by sequence, never by slot. Ending an
incarnation, by abort before publication, exit, kill, fault or bound
retirement, closes its edges, as does the FSD escrow move that takes an
issuer's two child ends out of its table: each handle drained at the end that a
recorded delegation or attenuation issued, or whose edge is still retained
and open, gets one revocation (operation close, outcome not applicable),
recorded before the slot is given back. The handle table remembers which
handles the trace issued, so closure does not depend on retention. Word 19
of that revocation, and of a `close` revocation, names the edge when its
issue is still retained, and is UINT64_MAX when the issue was overwritten:
the closure is always visible and an unknown link is visibly unknown. A
handle the trace never issued, with no retained edge, adds no event. A
construction refusal precedes every delegation record, so it has no edge to
close. A check whose issue was overwritten still reports zero (lineage
unknown).

Sequences start at 1 and never wrap. UINT64_MAX is never a sequence. The
last 2^32 sequences below it are a reserve for closing revocations. When
ordinary sequences reach UINT64_MAX - 2^32 the ring latches exhaustion: it
refuses every ordinary event, counts each in the drop count, and so never
reports a complete summary again. A handle becomes traced only when its
issuing event is retained, so after the latch no edge opens, and closures
still owed are at most one per live handle (64 process slots times 128
handles, 8192), far below the reserve; they keep being recorded. A closure
that found the reserve spent would be counted as dropped and reported lost
to the kernel caller, never as recorded. Incarnation numbers and the
exhaustion latch are
kernel-internal and are not encoded: schema 1 and both fixtures are
unchanged. A schema 1 reader that does not know the UINT64_MAX edge value
sees a link to a sequence that never exists, which it can only treat as an
unretained edge.

`ERROR_BAD_HANDLE` (-9) after a successfully authorized ordinal query is the
documented event-list exhaustion result. Other read errors are acquisition
failures, not exhaustion; a kernel that predates paging refuses any page
other than 0 with `ERROR_RIGHTS`, never with exhaustion, so a paged reader
cannot mistake it for the end of an answer. A consumer reads a trailing summary, requires its
latest sequence to match the sequence being captured, and, when latest is
nonzero, requires a retained event carrying that sequence. Evidence is
append-only and de-duplicated by event sequence across successful windows,
failed windows and transition retries; errors carry no event payload to lose.
Accumulated evidence outside a verified window renders only under UNKNOWN.
Empty or truncated history with loss is incomplete. A stable `latest=0` shortcut must also check
loss before returning an empty observation. Each query returns one event;
a consumer bounds the pages it reads and treats an answer longer than its
bound as incomplete. Global wrap can overwrite a
target's entire retained history. The ring retains 16,384 entries unless the
kernel build sets `ABSD_TRACE_RING_EVENTS` (a decimal count from 64 to
65,536; any other value fails the build). The count is a profile's memory
choice only: frames, the paged answer, edge and closure rules and the
exhaustion latch are the same at every size, and no record reports it, so a
consumer must detect overwrite from the drop count, never from an assumed
capacity. The word 19 lookup does not walk the ring: the kernel keeps, beside
it, an index from each (PID, incarnation, handle) with a retained issue or
revocation to its newest such entry, updated as entries are recorded and
overwritten. It answers exactly as the newest-first walk would (the walk
stays as its reference and as a latched fallback), costs four bytes per cell
for at least two cells per ring entry (128 KiB at the default size) and
changes no event, link, drop count or summary. If the index ever finds itself full or
inconsistent (its bound makes that unreachable), it latches the walk for the rest of the boot and
the kernel log records `AUTHORITY TRACE EDGE INDEX DEGRADED lookups=scan sequence=N` once
(source `authority`, warning): answers are unchanged, only the lookup cost returns.

`tests/fixtures/authority-event-v1.hex`,
`tests/fixtures/authority-summary-v1.hex` (words 6 and 7 zero, as a kernel
without them reports) and `tests/fixtures/authority-summary-v1-ended.hex`
(ended, floor 1) bind the kernel encoders and the
platform's actual runtime decoders to identical bytes. These vectors establish
wire interpretation only, not observation authority, scheduler behavior, or a
terminal process snapshot. Captures start unsettled and finish incomplete by
default. Only completed setup and observation followed by settlement
can produce COMPLETE. A child capture settles only on a summary that reports
`ended = 1` for a whole answer; the reader then leaves the reap to follow it.
A capture that never read such a summary (cleanup refusal, reap failure,
observation timeout, a kill, a failed query) remains incomplete without
per-exit completeness decisions. Consumers must not present them as complete execution traces.


## Bounded physical Console input loss

The kernel physical Console FIFO retains up to 8192 bytes, preserving enqueue
order and dropping new bytes beyond that bound. UART receive work remains at
most sixteen bytes per interrupt; input is serialized on the BSP. This is
bounded queue headroom, not physical flow control or an end-to-end delivery
claim for an arbitrary burst or consumer schedule. This slice installs no init
local-console relay, authentication or maintenance path.

At the Console read boundary, new serial/keyboard loss counts produce a
count-only `console-input` warning in the volatile kernel ring. No entered
bytes are included. Publication is attempted at most once per 1000 ticks;
a busy ring defers the count until a later read, and ordinary ring loss and
retention bounds still apply. No reader means no independent loss supervisor.
The warning identifies an incomplete input stream; it cannot recover a suffix
or establish that the consumer canceled the incomplete command.

The retained 393-byte reproduction, 4096-byte terminated line and two coalesced
4096-byte lines exercise the actual FIFO and readout in host tests. Wrap,
source order, over-capacity drop-newest behavior, count-only warnings and busy
publication are also checked. Init relay and actual UART/worker scheduling are
outside those tests. A later local-console slice must carry the matching relay
headroom separately and recheck its complete installed path. Claude git-0a
owns candidate acceptance; the original parent guest's coalesced-line outcome
remains unknown. Private input state is not a live-transfer schema, and this
change makes no replacement or post-effect rollback claim.

## Allocator peak record

Private query 258 returns a separate 256-byte version-1/kind-5 frame. Its
first five little-endian u64 words are version, kind, capture ticks,
`FrameAllocator.peak_allocated`, and frame bytes (4096). Current producers
zero the tail; new readers ignore unknown extension bytes. The shared
`tests/fixtures/frame-peak-v1.hex` binds the kernel encoder and runtime decoder.
Existing process, NIC, capacity, census and FrameStats records are unchanged.

The query requires Diagnostics READ, before frame access or output copying;
root Console alone is refused. It only observes the existing counter and
never resets it. This is the allocator high-water since its last reset,
which boot self-tests may perform. Boot-reserved frames are not included;
it is not the machine's total RAM or a complete kernel-memory census.

The platform's opt-in `sysinfo --frame-peak` renders a new named record with
version, peak_frames, frame_bytes, boot, ticks and scope. Boot identity comes
from the existing boot-id query. Read fields by name and ignore unfamiliar
fields; do not extend a positional parser for the normal sysinfo lines.
The mode adds no filesystem operation; ordinary process startup admission
remains unchanged. Its errors report refusal without an observation payload.
