# Private session generation v1

The served owner, runtime and file server share absd_fsd::generation.
No process, service command or retry policy is enabled by this interface.
A private endpoint owner pins the expected peer independently at spawn.
A process number, wire handle or decoded record alone grants nothing.

Each 176-byte record begins with SGEN, version 1, kind and two zero bytes.
The next 56 bytes are the 32-byte boot ID and the logical service, generation
and request numbers. Then come endpoint incarnation, pinned child handle,
observed PID, issuer process and issuer issue. Numbers are little-endian u64.
Generation and request sequences start at one and stop on exhaustion.

The last nine words are zero except for the fields below. The shared
[golden records](../tests/fixtures/generation-v1.hex) include an empty seal.

| Kind | Meaning | Payload in order |
|---|---|---|
| 1–4 | Reserve, commit, cancel, fence | none |
| 5, 9 | Retired member, started member | start request, constructor process and issue, account slot and issue, root process, member process, reservation slot and issue |
| 6 | Sealed | exact member count |
| 7 | Ready | none |
| 8 | Notice | reason and count |
| 10 | Legacy released | start request, slot, binding incarnation |

A settlement uses the fencing request on every record. Each member is one
bounded batch. Validate exact identities and the final count before accepting
completion. A fenced or consumed expectation never accepts another reply.
No downgrade or state transfer is defined.

## Construction

One in-process SSH generation (service 1, generation 1) exists per networked
boot. Local-only operation creates no remote owner generation. The owner
reserves before queuing, rechecks the authenticated source at preparation,
and retains the same permit through construction, delivery and child ending.
Cancellation and generation fencing prevent late publication. The kernel
continues to select parent-bound roots for both origins.

A remote LEASE_ROOT request uses private reserve version 2. The 56-byte
request identity follows the opcode and version and precedes the unchanged
v1 fields. The complete body enters the PREPARE digest. Untagged callers
retain v1. A child cannot supply a generation. FSD derives it from the exact
source reservation and checks issuer, account and parent against kernel
status before installing the new row. No service-control or startup schema
changes. The paired runtime and FSD must agree on the private version.

## Sealing protocol

Only the owner of CONTROL can initiate a seal. This implementation provides
the exchange and drives it on the host. No production event initiates it.
The peer and issuer come from the private endpoint owner. FSD also checks
the selected generation and each accounted issuer against kernel status.
On this combined boot the first generation is the only one. A seal is
irreversible. A failed observation cannot reopen admission.

Private FSD opcode 44 carries a one-byte phase, one-byte index and a v1
Fence record. Inventory phase 0, index 0 closes admission. The reply
payload echoes phase and index, then gives a one-byte member count and a
v1 record. Inventory records identify the obligations only. The index
equal to the count echoes Fence to end the inventory. In receipt phase 1
the same indices return confirmed members, or AGAIN while outstanding.
The final index returns Sealed with the exact count, including zero.
Replaying a lost answer reads the same cut. The usual CONTROL request
sequence and framing still apply. Each ledger step takes one exchange.

The owner retains the same permits across queueing, construction and
retirement. Only the owner may record process completion for the exact
permit after definitive cancellation or settled child end. The FSD side
separately requires physical closure, effect settlement, commit completion
and the kernel process observation. A reused row without that observation
leaves settlement unknown. Client death cannot establish a write outcome.
The terminal result does not certify transport reap or authorize a retry.

In legacy mode remote BIND appends the 56-byte start identity after mounts.
Its successful request number is the incarnation for every slot it binds.
Remote RELEASE repeats that identity after the primary slot. The untagged
local forms stay unchanged. A receipt requires successful release, commit
and the existing keeper-only quiet observation for each primary and spare.
A successful RELEASE alone is insufficient. This path never retires an
accounted row or closes CONTROL.
