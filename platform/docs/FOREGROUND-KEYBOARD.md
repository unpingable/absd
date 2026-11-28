# Foreground keyboard endpoint

This private interface separates a supervised command's keyboard from its
file or pipeline stdin. It supplies the primitive for native paging; this
phase does not add `more`, automatic `man` paging or Unix termios. Native
operation is accepted through the real SSH PTY and managed-local consumers,
not inferred from host protocol tests or a successful typecheck.

The existing shell/server channel remains roles16/17 and is never delegated
to commands. A fresh restricted events-reader/requests-writer pair uses
roles23/24. Role22 remains clock-owner authority. The broker requires the
complete distinct pair. Runtime `foreground::give_next_child` arms only one
spawn; failure, explicit cancellation and re-arming close unused child ends.
A child never forwards its own endpoint automatically. The old raw-keyboard
bindings are separate and confer no authority through this interface.

`runtime/src/keyboard_wire.rs` is the common transient version1 encoding:
28-byte header, at most32 payload bytes, separate child identity, lease
generation and request correlation. Unknown direction/version/opcode, partial
or duplicate startup roles, invalid payload and stale correlation refuse.
This is not a persistent state-transfer format, syscall ABI or downgrade
guarantee. Replacement retires the old lease before constructing another;
stable session identity never revives fenced handles.

The producer attests stdin/stdout/stderr terminal provenance. The shell then
uses the actual stage's route, including redirected stderr aliases, pipe and
capture outputs. Neither TERM, the size Cell nor session-control presence
establishes that stdout is a terminal. Direct SSH PTY exec has its own owner
and restricted endpoint, without the shell's general controls. Non-PTY
commands have no interactive output grant.

The actual consumer declares terminal input UNUSED or DATA. UNUSED is
irrevocable for that child, before terminal data reads. It is a cooperation
contract, not revocation of kernel read rights or proof that aliases ceased
to exist. All other live potential terminal-data readers must declare UNUSED
or end before one terminal-output child receives keys. An unresolved reader
keeps acquisition pending in cooked mode for at most 5000 ticks inside the
60000-tick client acquisition deadline, servicing other endpoints, exits and
interrupts. Settlement leaves time to deliver a known refusal before the
client deadline. No
executable-name inference or implicit UNUSED is permitted.

Acquisition pauses ordinary delivery without clearing it. Draft, paste,
queued ordinary bytes and the original terminal FIFO must be empty. FIFO
emptiness uses nondestructive `pipe_info` under the producer fence; FILE/PIPE
data is never drained or counted as terminal input. Pending input preserves
its bytes and cooked meaning. After Prepare, the owner checks child liveness
and the same FIFO, then Commit obtains READY. A post-mode-change refusal goes
through restoration before it is reported as known.

Only the live lease gets immediate, non-echoed key events. Queued and in-flight
framed key bytes together are bounded at512 per channel, with64bytes of
control headroom and at most32 key payload bytes/event. Writers use observed
free space and exclusive writer ownership before a whole-frame transfer;
unexpected partial writes poison that endpoint. Child backpressure never
blocks interrupt or upstream restoration. Control replies preserve their
order while taking priority over unforwarded keys.

The supervisor retires the selected child's lease on its own exit or error,
even while another stage or copier lives. Release, EOF, Ctrl-C, kill,
disconnect and session end use the same restoration path. The producer's
retired high-water mark applies only to lease generations, never an unrelated
intent-only child. Delayed READY cannot reactivate a retired lease. Unknown
producer mode after the60000tick transition bound ends only that managed
conversation; no new prompt is printed. Human reading time has no timeout.
A dead peer requires local reset, not a fictitious delivered RESTORED reply.

Endpoint closure ends the keyboard lease independently of the program's
status, through the same restoration path. A child that closes its endpoint
after its last whole request, leaving no unread request bytes, has released
the keyboard, not its session: a direct SSH child (`man` or `more` without
a terminal, which connect and then drop the endpoint) keeps running. Cooked
delivery of its stdin resumes, and its remaining output and its own exit
status reach the client. The supervisor takes one undeferred status look at
the release, so an exit that closed the endpoint is reported at once; a
child whose status cannot be observed still ends abnormally. Unread request
bytes at closure (whether or not a reply was still queued), a request torn
by the closure, a malformed request or any other endpoint failure is loss:
after a final actual status observation, an available exit code is
preserved and a live or unknown child ends through failure cleanup.
Preserving that code does not establish successful control restoration or
service health.

Local selection and kernel maintenance routing precede key delivery. A hidden
active lease is suspended; focus loss during acquisition retires it. Private
kernel Ctrl-]k entry and Ctrl-]r return notifications reach the Manager even
during input quarantine, never the application. Return focuses only the
active view. Explicit paste cancellation retains its quarantine across raw
restoration, including split markers. Plain UART input does not identify
whether a byte batch was physically typed or pasted.

## Construction and checks

Every executable that may receive23/24 must consume the matching startup
parser/runtime. Rebuilding only the shell while retaining incompatible old
command runtimes is invalid. The candidate handoff enumerates the exact
operator composition from `operator_image.py` and the core receipt:

- Rebuild the native core and SSH programs, including shell aliases.
- Rebuild the C runtime kit and relink the18 C commands against it.
- Rebuild the8 Rust ports with the matching runtime.
- Keep copied aliases byte-identical to their rebuilt originals.
- Rebuild any additional application included in the admitted image that may
  receive the endpoint. The construction receipt covers those exact buffers,
  not arbitrary independently imported legacy executables. There is no new
  automatic ELF capability marker or backward-compatibility guarantee here;
  an older startup parser may refuse these roles before acquiring any keys.

The normal operator composition excludes matrix helpers. The existing
`sh-probe` now has `keys`, `keys-data N`, `keys-producer N DELAY`, `keys-exit`
and `keys-stall` modes for an explicitly owned native test occurrence. Stage
the freshly built helper through the ordinary writable-home/SSH path; do not
silently add it to the canonical system composition. The data mode uses a
fixed256byte buffer, at most65536 data bytes; the producer streams at most
1048576 bytes with at most4000ticks declaration delay. No pager behavior is
inferred from these probes.

Host controls run through `scripts/test-foreground-runtime.py`,
`scripts/test-foreground-supervisor.py`, broker tests and the actual SSH
suite. The runtime/supervisor tests explicitly substitute primitive pipe and
owner operations; actual child liveness is a separate observed input.
Kernel `scripts/test-keyboard-startup.py` consumes the shared startup vector;
its router/relay tests cover maintenance notification and overflow recovery.
Native code checks use a private copied current standard-library metadata
snapshot and do not produce a reusable guest or prove runtime behavior.
The steward's full native pipeline, independent code review and real SSH/local
transition tests remain the integration boundary.
