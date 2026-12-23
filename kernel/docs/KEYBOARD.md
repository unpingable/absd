# Keyboard event authority (Phase 1, source integration)

The call `keyboard_control(handle, op, arg)` uses selector `0x7fa9`. It was
introduced as an additive ABI 1 call and is retained in ABI 2, the current
generation. Existing syscall numbers remain unchanged.
The kernel records the full original init PID at successful trusted root
construction, before activation. Generic kernel-root construction, PID 1,
parent 0, a process slot or a guessed local handle does not confer authority.

| Operation | Value | Handle | Argument | Success |
| --- | --- | --- | --- | --- |
| `KEYBOARD_OPEN_ADMIN` | 0 | 0 | 0 | Caller-local admin WRITE handle, original live init only |
| `KEYBOARD_DESIGNATE_SELF` | 1 | Admin WRITE | 0 | Caller-local claim-only READ control view |
| `KEYBOARD_CLAIM` | 3 | Current claim-only view with READ | 0 | Caller-local event READ lease |
| `KEYBOARD_REVOKE` | 4 | Admin WRITE | 0 | 0 |

Errors are `-1` for missing authority or rights, `-9` for invalid, stale,
wrong-kind or wrong-owner handles, `-11` for absent valid observation, live
lease, unavailable source or target CPU/departure state, `-22` for operation
or reserved-argument shape, and `-24` for a full handle table. The claim view
is a control object, not a readable event object. No WAIT right is added.

Only init-self enrollment is exposed. Operation 2 is unused and returns
`-22`; no child enrollment or target-local handle is part of this change.
Created and terminal callers refuse. An AP-owned, stopping or undeparted
caller refuses with `-11`; enrollment never reclaims or migrates a CPU claim.
The BKL covers checks, local view insertion and revalidated commit. Failed
insertion or commit preserves prior authority. Successful designation retires
the old lease and issues a fresh designation identity.

Neither keyboard kind transfers through legacy spawn, spawn_many_copy or
spawn_image, even when requested rights are zero. Same-process duplication
can only narrow rights and must validate current embedded identity first.

Only aliases carrying READ retain an event lease. Final READ close clears
eligibility and queued records. Claim-only aliases do not retain events.
Final WRITE-bearing admin close retires subordinate authority; zero-right
admin aliases do not keep it alive. Reopening admin never renews an old
claim. Owner exit, kill, fault and Created rollback retire designation even
when no READ was ever issued. Process-table release and PID rewind retire
before reuse; an old alias close cannot decrement a successor's readers.
Original init exit permanently disables admin opening for that boot.

The fixed 64-byte little-endian ABI records are defined by
`abi/src/keyboard.rs`: PRESS, RELEASE, SYNC and LOST, one selected keyboard,
128 queued records. `src/keyboard.rs` owns the allocation-free Seat. Its
full owner PID, stable logical seat, attachment, designation generation and
lease epoch are carried intact by kernel handle objects. Admin alias lifetime
has its own checked generation; Seat remains the sole original-init lifetime
authority. These Rust structures are internal state, not a transfer schema.

READ accepts 64, 128, 192 or 256 bytes and returns one to four complete
records. Buffer addresses need only satisfy the ordinary writable user-range
rules; there is no record-alignment requirement. The entire requested range is
checked before the queue is inspected for consumption. The kernel snapshots
records into bounded scratch, copies them, then consumes only on copy success.
Empty live queues return `-11`; stale/invalid/wrong-owner handles return `-9`,
missing READ returns `-1`, bad lengths or nonzero read timeout return `-22`,
and invalid output ranges/copy failures return `-14`. Failed copies leave the
queue intact; bytes already copied to user memory are not rolled back.

Use existing `wait_readable` explicitly: one to eleven full handles, positional
duplicate bits, level readiness and whole-set validation. A ready Pipe does not
hide a stale keyboard member. Timeout zero is indefinite, MAX is a poll, and a
finite deadline remains checked `now + ticks + 1`. Completion re-resolves the
full process-local handle, READ right, owner, attachment and lease epoch under
the BKL. Revocation, final close and terminal source fence complete an armed
wait with `-9`; stopped/retired waiters cannot complete. The first serialized
completion wins. An indefinite wait containing a current Console READ or a live
keyboard READ owned by that process keeps the boot alive. Pipe-only and invalid
keyboard sets do not acquire input liveness. Finite/poll behavior is unchanged.

In the installed USB text console, hold a single printable character or
Backspace/Delete for half a second to repeat at up to 25 per second.
Shift is supported. Changing modifiers may require a fresh press.
A busy reader skips repeats. Enter, control chords, raw keyboard events
and the installer get no software repeat. Focus changes, loss of the
input channel or an unavailable repeat clock require a new press.

The native xHCI path feeds only matching, validated current interrupt reports
through the shared physical/Caps translator. Text and event focus are exclusive:
UART always remains Console input, while keyboard text is suppressed during an
event lease. Physical and Caps state still progresses in both routes. Focus
cuts purge pending keyboard-tagged Console bytes, preserve UART and republish
Console level before waking readers. Already delivered bytes/events/completions
are not recalled. Terminal transport fence/quarantine retires the lease before
later publication. Recovery restores source availability only, with no baseline
or eligibility inferred. SET_IDLE duration zero does not promise an immediate
unchanged report. A silent keyboard may keep CLAIM at `-11` until a real valid
interrupt report arrives; no blocking GET_REPORT runs in per-tick progress.

ProcessTable owns the only Seat. Its operations and immutable KeyboardReady
snapshots are covered by the existing BKL. Both keyboard handle kinds, including
rights-zero aliases, constrain scheduling to BSP. Seat records a bounded pending
purge bit when a routing cut occurs, including lifecycle cleanup. Native code
extracts that effect in a short table scope, ends the borrow, then touches the
BSP FIFO with IF clear and scans wakes. An AP leaves the effect for BSP and publishes no
readable wake while it is pending. BSP scheduler reconciliation applies it
before the boot-liveness decision. Stale closes produce no purge. READ's copy
callbacks use copied AddressSpace metadata only and never reacquire the process
table. Native Rust layout remains internal, not a transfer schema.

This is source integration with host tests and actual binary compilation.
Native hardware routing, input delivery, wait races and MWM consumption remain
unqualified until the later composed candidate freeze and native gates.

There is no implicit renewal after owner death, final READ close or terminal
source fence. Recovery requires fresh designation and claim against an actual
valid observation. A wedged init/MWM has no separate keyboard controller,
trusted emergency key or guaranteed visible local recovery; existing serial,
machine recovery or restart remains the recovery path. Display masking and
console restoration do not fence writer aliases.

Replacement work must separately establish hardware quiescence/fencing,
versioned state conversion, explicit authority reconstruction, successor
validation and commit/refusal. No state export, automatic downgrade or
post-effect rollback claim is made by this source integration. Host tests and
source checks do not qualify runtime cross-table enrollment, hardware input,
SMP routing, wait completion or live kernel replacement.

## PS/2 source

The opt-in boot word `ps2-keyboard` feeds this seat and the Console FIFO
from an i8042 keyboard instead of a USB one, through the same translator.
[PS2-KEYBOARD.md](PS2-KEYBOARD.md) states what that source can and cannot
report (baseline, attachment, loss, repeat) and that it is host-tested
only. The two words are refused together.

## Init-selected userspace consumer

The source/host Task5 consumer and its bounded MIK1 policy protocol are
specified in [MWM-INPUT.md](MWM-INPUT.md). Matched absd-user control wrappers
preserve `Error::NotImplemented` on old kernels; `KeyboardReader` returns
whole-record counts from one nonblocking READ. `KeyboardSession` enrolls
original init itself and retires its handles on every scope exit. Only the
initial not-yet-issued CLAIM may remain pending; no retired lease renews.
This adds no ABI generation or wire-record change. The selected two-client
fixture, its normal F6 policy and its observation pauses do not establish
ordinary desktop focus or independent local recovery.

Stock Console text translation tolerates a nonzero reserved report byte and
usages above 0xa4. Unmapped usages count as unmapped; ordinary mapped keys
still produce text. Invalid length and rollover/error key state still refuse.
The event path rejects reserved/OEM reports, reports LOST without baseline,
and resumes only with a fresh valid SYNC. No malformed input becomes an event
edge. An AP with a pending BSP text purge suppresses Console readiness only;
pipe data, EOF and invalid-handle completions continue through the wake scan.

The native keyboard fixture and its build profiles/transcript apparatus are
held on the preserved source branch. This source landing supplies no native
acceptance or replacement/downgrade claim.
