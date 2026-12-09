# Neatvi 17 for a managed ABSD terminal

Use the [collection build and verification commands](../../docs/PORTS-COLLECTION.md)
with the single [pinned commit archive](PIN). The resulting private stage
contains `bin/neatvi` and the exact ISC copyright and licence block from
upstream `vi.c`. The collection does not add it to the operator image.

Use `neatvi [-v] [--] [file ...]` in an ABSD session with managed terminal
input and output. The program requests the existing foreground lease before
its display starts and reads keys from that lease. It translates carriage
return to newline for Neatvi's input parser. On ordinary exit it requires
the original owner's restoration acknowledgement. A refused lease or lost
restoration is an error. Ctrl-C and paste behavior remain with the session
owner. The initial display uses the session's size observation if available
and otherwise uses Neatvi's existing defaults.

The selected profile supports visual editing and built-in ex commands such
as `:w`, `:q` and `:wq`. Batch ex startup, shell commands and filters,
external quick commands, LSP, suspension and signal-driven resizing are
outside this profile. After resizing the SSH terminal, press Ctrl-L in normal
mode to read the latest dimensions and redraw within the current lease. The
redraw keeps the previous geometry when the size is unknown or has fewer
than four rows. File saves
for an already opened regular file with unknown modification time use a
distinct temporary in the same directory, sync it, and atomically rename
it. This path requires directory-entry authority and supports files up to
1 MiB. Before replacing the document, the editor checks the destination's
identity, metadata and exact loaded bytes. An observed change or failed
write leaves the edit in the buffer. Use `:q!` to discard it. Another
writer can act between the final check and rename. Saves outside this
path keep the upstream in-place behavior and report truncate errors.
A new document's first save, and a forced `:w!`, are in-place writes. When
the written file then has unknown modification time, the editor reads it
back and keeps those bytes as the baseline, so later plain saves of the
same document take the checked path above.

The recipe verifies the exact archive and notice, applies the adaptation
to separate scratch trees, and runs 60 upstream tests with the default
POSIX build. Its managed Linux PTY checks cover immediate insertion,
fencing external commands, exact shorter-file save, startup refusal and an
unacknowledged restore. The Linux test facade uses real host termios solely
on a separate descriptor to model managed input without delivering keys to
stdin. Direct reads fail immediately and stdio reads time out against an
open, empty pipe. The ABSD target links the existing
C kit foreground consumer and uses no POSIX terminal calls. Two fresh
target builds must agree and both pass the C ELF and map check. The recipe
also rejects linked POSIX terminal and upstream shell helpers.
