# MWM session on a Linux host

The native graphical session (`docs/MWM-SESSION.md`) built and run as ordinary
Linux processes, for fast iteration on compositor and client code
(absd-coord#283). Headless: the screen is a buffer you can dump, not a window.

This is host behavioural evidence. It makes no claim about native
presentation, native input, scheduling or ABSD enforcement, and a pass here
admits nothing natively.

## Run

```sh
make mwm-linux-test
```

That builds the backend, runs its own tests, checks the display model against
the kernel's display rules, builds `build/mwm-linux/mwm-linux` and runs the
six native session checkpoints against it. It needs `rustc`, `cargo` and
Python 3 on an x86-64 Linux host and no QEMU. The session takes about five
seconds; its record is in `build/mwm-linux/session/` (serial log, six screen
dumps, `RESULT.txt`).

To drive a session by hand, start
`mwm-linux --serial S.sock --monitor M.sock`, connect to `S.sock` to read what
the serial line would carry, and send `sendkey <key>`, `stop`, `cont` and
`screendump <file>` to `M.sock`. The session starts when the serial socket is
connected.

## What is shared with the native build

These files are compiled unchanged, by path:

- the compositor loop that runs inside init: `user/src/mwm_session_guest.rs`;
- the terminal and operator client: `user/src/bin/mwm_session_client.rs`;
- the catalog programs the terminal starts: `hello_b`, `exit7`, `fault`,
  `sleeper`;
- every `user/src/mwm_*.rs` module they use (frame transport, focus router,
  terminal, canvas, decorations, jobs, policy).

The scenario and its oracle are also shared: `run.py` imports
`scripts/mwm-session-run.py` and replaces only the command it starts. The
Linux session offers the serial and monitor sockets QEMU does, so the same
checkpoints, frame-hash checks, glyph checks and distress markers apply.

## What is modelled here

`absd_user.rs` presents the `absd_user` call surface those sources use;
`host.rs` plays the kernel behind it.

| Native | Here |
| --- | --- |
| Process | A forked Linux process. A fault is a real signal; the vector, address and error code are read from the signal frame. |
| Handles and rights | A per-process table in a mapping all the processes share. A refusal is this code checking, not the process being unable to reach the object. |
| Pipe | A 1,024-byte ring in the shared mapping with reader and writer counts, as native. Linux pipes are not used: their smallest size is 4,096 bytes and they do not report the counts. |
| Display calls `0x7fd0`–`0x7fd3` | `display.rs`, a transcription of the rules in `src/display.rs`: one writer generation, a rising sequence, whole rectangles inside 1024x768, mask to background. |
| Keyboard | Records in the native 64-byte form: a sync, then one report per 8 ms. `sendkey` changes one key per report; a test can queue a report that changes several keys at one tick. |
| Serial console | A Unix socket. Output only. |
| QEMU monitor | `sendkey`, `stop`, `cont`, `screendump` on a Unix socket. |

## Where it differs from native

- **No enforcement.** Same UID, one shared table. Authority is modelled.
- **The display rules are a copy, not the kernel's code.** `src/display.rs`
  keeps no pixels outside its own tests and is tied to the kernel's handle
  table. `examples/mwm_display_model.rs` holds the copy to it: it drives
  `display.rs` and the kernel's `DisplayState` through one stream of
  operations and requires the same answer and pixels after every step, and
  the same description record on each step that asks for one, so a rule
  changed on one side only fails `make mwm-linux-test`. It also starts both
  near the last generation and sequence numbers and compares them to the
  end. The order of checks in the call layer
  (`host.rs::display_call` against `src/syscalls/display.rs`) is still a
  transcription, covered by `tests.rs` alone.
- **A page fault that natively reports error 7 reports 6.** The `fault`
  program writes to an address that is mapped supervisor-only on ABSD and not
  mapped at all on Linux. The on-screen outcome text differs in that digit.
- **Keyboard enrollment never waits.** There is no USB enumeration, so the
  claim succeeds at once and the pending-claim path is not exercised.
- **The keyboard queue is unbounded** and never reports loss.
- **`stop` pauses only the compositor,** between two turns of its loop.
  Clients keep running but cannot change the frame. QEMU stops everything at
  an arbitrary instruction.
- **Waits poll** every 200 microseconds. The native claim of no periodic idle
  wake is not something this can show.
- **`0x7fd4` (console restore) and `0x7fdf` (fault fixture) are refused** as
  not implemented. The session does not use them.
- **x86-64 only,** because the shared sources contain x86 instructions.
- The `elf_sha256` in the boot line is the hash of the client's source file.

## Comparison with the native-08 record

A terminal frame contains no clock, so equal text gives an equal frame hash
on both targets. `run.py` carries the seven terminal frame hashes from the
native-08 serial log and requires the first to match. On this source the host
reproduces four of the seven, including the initial prompt and the frame
after `hello-b`. The others are intermediate frames whose content depends on
when a redraw fell, and the frame showing the fault outcome, which differs by
the error code above. Native-08 was built from an older commit, so a later
change to the terminal's text would also show up here.

## Several key edges in one compositor turn

The focus router keeps one undelivered key edge per client and replaces it
with a reset and a state sync when a second arrives, so a client that acts on
presses types nothing. The first version of this host keyboard handed over a
press and its release together and met that with an empty client pipe; the
session loop then wrote one input message per turn. QEMU's `sendkey` holds a
key for 100 ms, so the native runner did not meet it.

The session loop now writes a client's pending messages after every keyboard
record it accepts, and only a full pipe leaves an edge to be replaced
(absd-coord#164, `docs/MWM-INPUT.md`). `tests.rs` runs the unchanged loop
against a stand-in client for both cases: two keys changing in one report with
room in the pipe, and twelve edges into a pipe the client has stopped reading.
The host keyboard still reports `sendkey` one edge per 8 ms.
