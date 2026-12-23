
### Private served transport

The optional SSH_TRANSPORT_ELF occupies catalog index 46. It does not
consume the reader slot. Release construction records the selection in
build.kernel_image and artifacts.iso.embedded_transport, with the ELF
digest in artifacts.files when present. An empty selection reserves the
slot. Headless and managed console selection are independent of it.

The stable worker alone receives SSH_COMMANDS (35, write) and SSH_EVENTS
(36, read) beside NIC, FSD and liveness. Its child-facing peer receives
TRANSPORT_COMMANDS (37, read at index 1), TRANSPORT_EVENTS (38, write at
index 2) and LIVENESS (18 at index 3). The first and last handles are
startup and a write-only pipe drained by init into the sshd service log
using the transport PID. No process rights are requested. Init sends
generation, exact child handle, PID and server PID in the private SRL1
offer. It relays data on fresh child pipes and prefixes the command pipe
with the generation as a little-endian u64. See kernel docs/USERSPACE.md
for the paired record schema. These are observations only. No new
role is inherited by a session.

The paired transport runs the SSH packet and channel engines. The
constructor retains the NIC, listeners, terminal and session roots. A
private STP v1 exchange has a bounded body and includes the boot, service,
generation, request and connection. Only one exchange may be outstanding.
The owner checks principal policy and request order. It never waits for
a transport answer in the foreground loop. The transport trusts its
private command pipe for startup identity material, and the owner trusts
the transport to perform cryptographic verification.

The owner bounds Ready at 10000 ticks after it sends Init, including a
child stuck before its first read. A retained configuration reply slot
that skips a question sends a negative answer. The next slot can proceed.
The private progress cell starts at zero. The transport publishes 1 after
receiving the complete Init frame. Init allows 10000 observed ticks from
that witness for engine setup, excluding observation gaps over 2000 ticks.
After writing Ready the initialized read loop publishes 2 and subsequent
beats. Init can first observe an already ready child. A private progress
cell value of u64::MAX requests exit. The owner
stops routing on pipe loss, fences the session generation, terminates its
roots and drives one sealed inventory or receipt exchange per pass. A
complete result requires both the constructor's exact process observations
and FSD's final record inside the original 30000-tick interval. A late
receipt cannot turn unknown cleanup into success. Before admitting a successor,
init requires exact reap and each separate completion. CONTROL action 2
of SESSION_SEAL echoes the new u64 generation and the exact previous
fence after checking final completion. Request counters continue across
the change. No session or engine state transfers. The owner revalidates
the active policy, reloads the existing identity and requests fresh
entropy. A new listener requires Ready and init confirmation before use.
Served images select the bounded replacement policy. CHECK and ADMIT
carry one matching little-endian u64 query id. ACTIVE acknowledges
publication on this generation. NOTICE is presentation text for the
managed terminal. The service control request still uses ABSDSC01.
Only the local manager stamps session zero. For SSH, refusal reasons
13 and 14 mean local-only control and a full restart window. See svc(8)
for status, history and local repair commands.
