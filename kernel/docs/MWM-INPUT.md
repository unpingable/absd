# Init-selected MWM physical input consumer

This source implements Phase 1 input for the two-client successor fixture.
It is selected by init's existing `0x4d57` mode with the user
`mwm-successor` feature, through `mwm_coordinator.rs` to
`mwm_successor_guest.rs`. Its actual child is `mwm_successor_producer`,
installed as `EXTERNAL_WORKLOAD`. The historical `mwm` program is unchanged.
Host controls and compilation do not qualify native keyboard input, physical
routing, hardware recovery, wait races or ordinary desktop focus.

Only original init opens keyboard admin, designates itself and claims READ.
An initial CLAIM `-11` may remain pending until a real valid observation;
normal service turns retry that first claim, with Console readiness as a wake
source before a READ lease exists. Text is never converted into events. An
issued lease is never reacquired automatically. READ/source refusal retires
the enrollment and resets logical client state while frame peers continue.
Unsupported `-38` is reported explicitly; this consumer requires the separately
supported `wait_readable` interface. Init's death disables administration for
that boot. A producer crash is not keyboard-owner death.

## Startup and wire format

Each producer receives `[frame WRITE, configuration READ, input READ, Console]`.
Configuration contains exactly five little-endian u64 words: session,
generation, frame count, delay and crash flag. Its Pipe closes after those
words. Each distinct input Pipe has only one writer, held by MWM; it is not
an interactive extension of configuration.

MIK1 records are exactly 96 bytes, little endian, with no native Rust layout:

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | ASCII `MIK1` |
| 4 | 2 | Version 1 |
| 6 | 2 | Kind: 1 RESET inactive, 2 RESET active, 3 policy SYNC, 4 physical edge |
| 8 | 8 | Nonzero client session |
| 16 | 8 | Nonzero checked focus epoch |
| 24 | 8 | Nonzero checked per-channel message sequence, first 1 |
| 32 | 64 | Canonical keyboard record for SYNC/edge; all zero for RESET |

The canonical decoder is `absd_abi::keyboard::Record`, shared with the kernel
and SDK. Only MWM checks physical seat/attachment/lease identity and physical
sequence continuity, before reserved-key or unfocused filtering. A first
SYNC can have any nonzero seat-global sequence. LOST can explain a forward
gap; it clears known state, and fresh SYNC is mandatory before edges.
A policy SYNC is the latest observed baseline with F6 omitted, retaining
its observation identity, sequence and tick. It invents no hardware sequence,
PRESS or repeat. The receiver validates outer session/epoch/message sequence;
physical gaps from intentional MWM filtering are expected there.

## Focus and bounded progress

The first live client becomes focused after valid baseline. Physical F6
PRESS cycles the two live sessions. F6 PRESS and RELEASE never reach a client.
A held F6 in SYNC seeds the latch without switching, repeats do not switch,
and LOST clears the latch until a new SYNC establishes physical state. With
one survivor, F6 preserves its focus. This is normal fixture selection, not
an emergency recovery key. No layout or repeat service is added.

Each focus cut replaces unsent edges with RESET inactive for the loser and
RESET active plus policy SYNC for the winner. The loser clears held/repeat
state after receiving RESET. Bytes already written into a Pipe count as
delivered and cannot be recalled or have effects undone. One pending edge
per client is bounded; a second unsent edge replaces backlog with RESET and
the latest SYNC rather than replaying presses. Unknown baseline stays unknown.

That replacement is the answer to a client whose input Pipe is full, and a
client that acts on presses loses the ones it covers. One HID report can
publish several transitions at one tick (a key released as the next goes
down, or Shift with a letter), and a turn reads up to four records, so the
loop must not leave an edge unsent while the Pipe has room. The slice-4
session loop (`mwm_session_guest.rs`) therefore writes each peer's pending
messages after every accepted keyboard record, and again once per turn, until
the router is idle or the Pipe lacks 96 bytes. An edge is then replaced only
when the Pipe was full when the next one arrived, and an edge accepted before
a focus cut in the same turn reaches the client that had focus. The router's
state stays one RESET, one SYNC and one edge per client, so a peer receives
at most three messages per accepted record and three more at the end of the
turn. The alternative, a per-client edge queue, would add router state and
still drop a queued edge at a focus cut (absd-coord#164).

When the Pipe is full, nothing wakes MWM as the client makes room: pending
messages leave on the next turn that keyboard or frame readiness starts. A
press that arrives while a RESET or SYNC is still unsent is part of the
synced state and is not delivered as an edge.

The slice-3 successor loop (`mwm_successor_guest.rs`) is unchanged and still
attempts one input message per peer per turn. Its producer reads only held
state, which the SYNC carries.

MWM observes input Pipe space and readers without blocking, then writes one
complete 96-byte record only when space is at least 96. The sole writer's
space cannot shrink before that write except through reader closure. Partial
write, closure or error permanently retires that input channel. No new focus
bytes follow its partial prefix. A receiver discards incomplete EOF records
and clears logical held state to unknown, not physical all-keys-up. Only
retiring that peer and ordinary spawning a fresh peer, or a fresh boot,
creates a replacement channel. The fixture's second pair uses that ordinary
spawn path while retaining the original physical lease and continuity.

Every normal pump turn services at most four keyboard records, visits each
frame peer once, and attempts at most one input message per peer (the
session loop: at most three per accepted record, as above). Buffered
frame tails/queued frames keep the loop runnable. Otherwise the wait set has
at most three READ handles: keyboard or pending-enrollment Console, plus two
frame Pipes. Zero timeout remains indefinite when no real deadline exists;
finite waits serve the fixture's actual 30,000-tick scenario deadline. The
producer polls input between bounded frame writes, retaining a 256-byte tail
instead of blocking an entire frame. Input refusal preserves frame output;
known held keys tint the existing scene, while unknown state adds no tint.

The existing pixel-acknowledgment checkpoints deliberately pause the fixture.
No input fairness or continuous desktop service is claimed during those
observation pauses. A wedged init/MWM has no independent keyboard controller,
trusted emergency key or guaranteed visible local recovery. Serial/machine
recovery or restart remains necessary; display masking does not fence aliases.

## Bounded observations and validation

The actual init emits:

- `MWM INPUT ENROLL pid=... outcome=pending|claimed|refused code=...`
- `MWM INPUT RECORD seat=... attachment=... lease=... sequence=... kind=press|release|sync|lost`
- `MWM INPUT FOCUS session=... epoch=...`
- `MWM INPUT REFUSED pid=... code=...` or `MWM INPUT RETIRED session=...`

Each producer emits `MWM INPUT APPLY session=... epoch=... sequence=...
kind=reset-inactive|reset-active|sync|edge active=... known=...`, followed by
`held=unknown` or `modifiers=... keys=...` (six hex usages). This is emitted
after each complete policy message is actually applied. `MWM INPUT EOF
session=... reason=eof|refused|shutdown known=false` marks channel retirement.
Init permits 64 RECORD/FOCUS lines total; each producer permits 64 APPLY lines.
Each then emits one `MWM INPUT TRACE LIMIT role=...` marker. No per-frame trace
is added. Claims requiring observations beyond a cutoff remain unknown.

`make mwm-successor-test` runs the actual shared codecs/router/receiver/tail,
matched Rust wrapper boundary controls, actual Seat/Reports overflow controls
and existing successor frame controls. `make mwm-protocol-test` retains the
older protocol/coordinator controls. The named `held_key_focus_cut` verifies
that A becomes inactive/held-empty only after its delivered RESET, B begins
from explicit observed baseline, and release routes to B without a replay.
Additional controls cover held F6, first-read LOST/SYNC, backpressure, stale
identity/sequence, partial prefix/EOF, fresh peer replacement and fair frame
progress. Actual selected init and producer compilation is required too.
These are source/host claims; composed native acceptance remains open.

Known consumer limits: source retirement ends this MWM keyboard session for
the remainder of the boot, including after a physical replug. Fresh attachment
alone does not renew retired authority; the consumer has no renewal protocol.
Consumer-level replug acceptance remains open. The original slice-3 service
loop also waits on Console without draining it while a claim is pending, which
can repeatedly wake on undrained text. The slice-4 session drains at most 256
pending Console bytes per service turn and retries the claim immediately. While
pending it still waits on Console readiness, so a real observation can proceed
without an arbitrary retry delay; after enrollment, idle service waits
indefinitely on actual keyboard/frame readiness. No periodic retry timer is
used. This addresses the scheduling limitation without changing lease semantics.
Native acceptance must still establish replug behavior and real baseline/input
liveness before making those claims.
