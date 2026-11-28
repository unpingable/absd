# ps -A: what can name a filesystem program without a kernel ABI change

Scope: platform cc284062, kernel 4a3ac961 (read only). No kernel or record change.

## Sources examined

1. **The 256-byte process record** (kernel `src/observation.rs::process_record`,
   platform `runtime/src/observation.rs`). Words: version, kind, ticks, slot,
   pid, parent, program, state, wait, handles, exit status, fault vector, cpu
   claim, claim epoch, may_spawn. `program` is `Process::program`, an index into
   the embedded catalog (kernel `abi/src/program.rs::NAMES`, 0..=44). A process
   started by `spawn_image` carries the constant `IMAGE` (0xffffffff) and
   nothing else about the image: no path, no hash, no inode, no length.
   Proves: catalog identity for embedded programs, and that a row is a
   filesystem image. Cannot: say which file. **A real name for a filesystem
   program, observed by the kernel, needs a record change.** Not attempted.
2. **Catalog names.** ps already named 5 indices and printed `embedded:N` for the
   other 38. The kernel's `NAMES` table names all of them. Proves: the slot's
   catalog name. Cannot: say what a platform build placed in a slot (slots 30,
   33..36, 38, 44 can hold supplied images; ps keeps its shipped spellings for
   0/30/32/38/44).
3. **sshd's `SSH SESSION CHILD pid=N ... argv0=PATH` record**
   (`ssh/src/absd.rs`). Tried in the first version of this change and
   **rejected** (Codex review of bebc4e6b, REJECT). Init captures sshd stdout in
   chunks of at most 96 bytes with a fresh trusted `service.sshd` prefix on
   each chunk, without keeping line boundaries, and sshd logs user exec command
   text on stdout. A padded command can therefore put a forged
   `SSH SESSION CHILD ... argv0=/fake` at a chunk boundary and receive a
   genuine-looking record. The prefix authenticates the writer, not the event,
   and argv0 is also interpolated unencoded. ps no longer reads the ring, shows
   no `sshd-log:` suffix and emits no `path` fields.
4. **The session builtin `ps`** (`AbsdChild::describe`) knows pid and program for
   the same child, but only inside sshd's control channel for the current
   session. `ps -A` is deliberately independent of SSH and FSD; reaching it
   would need a new IPC. Not used.
5. **The shell / exec path** (`src/sh_host.rs`, `Command::new`). absd-sh starts
   commands itself and logs nothing about pid and program. No source.
6. **Persistent journal / logd** carries the same sshd record and shares its framing flaw, and needs FSD. Not used.
7. **Session membership.** No record field or log line associates a command
   process with a session. Parent PID shows lineage only, and orphans are adopted
   by init. Not correlatable.

## What ps now does

- IMAGE uses the full kernel catalog name for every embedded index (a host
  check compares the table against the kernel's `NAMES`, with explicit aliases
  for slots 0/30/32/38/44).
- Filesystem rows stay `filesystem-image`. Since 2026-11-16 a row may also
  carry `declared=NAME` (JSON `declared_name`): the display label its parent
  declared at spawn, which the kernel bounds but does not verify (kernel
  PROCESS-STARTUP.md "Display labels"). It sits beside the image column and
  never replaces it: a filesystem image that declares `init` still shows
  `filesystem-image`. The runtime declares the executable's basename only
  when it is already a valid label (1..=32 bytes of `[A-Za-z0-9._+-]`), and
  no label otherwise. Owner bounds (2026-11-16): it is untrusted display
  metadata, never identity, never a policy or authorization input, never
  evidence of which binary ran, and never on the serial console;
  `scripts/test-observations.py` checks that only the runtime, the decoder and
  ps name it. A verified executable identity (for example an image digest
  computed during staged load) is separate, later work, not replaced by this.
- `--json` emits only kernel-record fields; unknown state or wait codes are null.

## Remaining impossible without an ABI change

A verified name for a filesystem program (the declared label is not one), and
session membership. The proper path is a bounded image identity (path or content
digest the loader already has) in the process record: a future kernel ABI item.
