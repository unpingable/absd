# Native graphical session (slice 4)

Status: **opt-in experimental session; first native graphical workflow accepted**.
Native-08 passed the six-checkpoint TCG workflow described below. The source and
its fresh composed-init headroom census were accepted and landed in merge74
(kernel `0bbed75c696acdfa73d7c69019d2f91b1a7cdb6c`, platform
`19697f22a3863118cadf529d79d842e012e12d13`). This is a small interactive
successor to the two-client fixture, not the full #60/#165 desktop or a
supported ABI. Stock builds exclude it.

## Build

```sh
make mwm-session-iso
```

The target writes `build/session/session.iso` and
`build/session/artifacts.sha256`. It never launches QEMU. The ISO selects
`mwm-demo usb-keyboard halt-on-exit` and expects the existing pinned
1024x768 direct-color framebuffer.

A native run needs one x86 QEMU guest with `qemu-xhci` and `usb-kbd`.
`scripts/mwm-session-run.py` supplies those devices, establishes a real keyboard
baseline with Shift, drives the monitor's `sendkey` interface, and takes fresh
paused PPM screendumps. It requires an admitted execution host; do not run it on
the shared control host.

```sh
python3 -I scripts/mwm-session-run.py \
  --iso build/session/session.iso --output /short/path/session-out --accel tcg
```

The output directory must not already exist. The runner terminates only its own
QEMU after the final observation; that is not an orderly-shutdown claim.

## Operate

The boot starts two native clients in thin title frames:

- **terminal** starts focused. Type commands and Enter. Backspace edits the
  bounded line. US HID letters, digits, shifted punctuation, Space and Backspace
  are supported; arbitrary layouts, Caps Lock state and key repeat are not
  claimed.
- **F6** switches focus between terminal and operator. F6 itself is not sent to
  either client.
- **operator** shows ticks, focus epoch, held-key state and local redraw count.
  A printable key increments only that count. Its periodic frames continue
  independently of terminal jobs.

Terminal commands are `hello-b`, `exit7`, `fault`, `sleeper N`, `jobs`, `wait`,
`kill N`, `quit` and `crash-window`. Programs run as real catalog children with
captured console output; `hello-b` writes `user-B: hello from ELF userspace`.
A job leaves output on its own line rather than gluing it to a premature prompt;
the next prompt follows the actual output and outcome. `jobs` lists live jobs.
`wait` reports unfinished jobs without blocking the UI. `kill N` requests
termination and the later actual outcome is shown. `quit` and `crash-window` refuse while jobs are active.

When a terminal client has to shut down with jobs still present, it has one
1,000-tick stop budget for the job table. It reports each unresolved child
as `outcome=unknown io=retained` and exits with status 92, leaving its open
handles to kernel process teardown. Init treats status 92 as a failed session.
If init itself cannot reap a retiring display peer after a further 1,000
ticks of retries, it reports the retained generation and stops with machine
code 23 while it still holds that generation.

`crash-window` executes UD2 in the terminal process to exercise compositor
failure isolation; it is a deliberate diagnostic, not a normal close action.

A child fault is reported as a job outcome and leaves the terminal usable. If
the terminal process itself faults, MWM discards its queued work, masks its
pixels and continues the operator. Client retirement is bounded and nonfatal to
the surviving client, and retired titles are not redrawn. If both clients end,
init may finish the boot. There is no automatic application relaunch.

Pending keyboard enrollment drains at most 256 Console bytes per service turn
and retries immediately. Pending and enrolled idle waits both block on real
readiness; there is no periodic claim retry or periodic idle poll.

Display open, mask and last-writer close finish clearing before returning.
The kernel keeps exclusive drawing ownership and services pending interrupts
between groups of 16 framebuffer rows. Builds with display progress counters
require matching counters at a stopped capture before judging the frame.

## Verification

```sh
make mwm-session-test mwm-session-mutants
python3 -I -m unittest discover -s scripts -p 'test_mwm_build.py' -v
python3 -I -m unittest discover -s scripts -p 'test_mwm_session_run.py' -v
```

Host tests cover exact RGB332 glyphs, bounded commands, job state, focus,
decorations, survivor behavior, build selection and observer controls. They do
not establish native input or pixel behavior. The native runner checks actual
presented frame hashes against independent RGB332 surface hashes, font cells,
terminal/operator focus, real child outcomes, terminal-process failure and later
operator progress. Each capture is bound to its event's presented sequence: the
dirty frame after a job outcome, the exact operator sequence carrying the redraw,
or a fresh frame after terminal retirement. It rejects `ABSD PANIC`,
`KERNEL FAULT vector=` and client failure markers anywhere in the complete
serial log.

### Native-08 acceptance and evidence boundary

Native-08 passed on a build host under TCG with all six fresh screendumps, presented
RGB332 hashes and independent glyph checks:

1. The terminal and operator appeared after real xHCI keyboard enrollment.
2. `hello-b` produced its real output and `Exited(0)` outcome in the terminal.
3. F6 moved focus and a printable key redrew only the operator.
4. A child `fault` produced a `Faulted` job outcome while the terminal remained
   usable.
5. `crash-window` retired only the terminal process and masked its surface and
   title without reviving its pixels.
6. The operator continued presenting after terminal retirement, with balanced
   frame ledgers and no stale terminal pixels.

The run printed `MWM SESSION GUEST PASS` and rejected kernel, client and input
distress markers. The runner terminated its own QEMU after observation; this
was not an orderly guest shutdown.

Native-08 used the product ISO built at `8cb7a6f7` and the runner at
`b004bdeb`. Within the selected MWM session/canvas/input/frame/catalog Rust
sources, the only differences from accepted merge74 are
`src/user_program.rs` catalog-test formatting and `user/src/lib.rs` module
ordering. Unrelated composed kernel and init changes are outside that
correspondence. The integrated runner also derives catalog requirements from
the scenario's typed commands. Native-08 is historical evidence for the
accepted implementation, not a run of the exact merge74 or merge75 ISO. No
additional native occurrence is implied by this documentation update.

The xHCI re-arm fix landed separately in merge73 and passed five production KVM
keyboard regressions plus a TCG control. Those runs establish the keyboard
regression route, not a KVM run of the full six-checkpoint graphical session.

## Limits

- The terminal is a real process launcher, not a painted serial transcript, but
  it is not the full platform shell and has no filesystem interface. #133,
  #144 and #165 own the native shell/filesystem terminal and real file work.
- Pointer input, move/resize, hide/restore and their focus, capture and
  cancellation behavior are not implemented; #137, #164 and #165 own those
  workflows. Clipboard, login/lock, application state persistence and general
  desktop services also remain open.
- PID 1 remains compositor. #132 and #166 own compositor loss/replacement,
  display fencing, successor authorization and authority reconstruction.
  Client state export, input-lease renewal and trusted graphical recovery are
  not implemented. Serial and kernel emergency paths remain independent.
- Whole-display masks and synchronous strips can be visible between calls;
  atomic multi-client scanout is not claimed.
- The #129 performance, latency, backpressure and interference matrix is not
  established by this functional session. Backpressure in the supported
  session's client and compositor affects P5 readiness, frame publication
  and quit. These are liveness obligations for any claim that promises bounded
  progress. The dedicated demo and successor producer fixtures have their
  own coverage.
- #35, #123 and the named device owners retain physical display/input and
  machine-specific support. No physical display, scanout timing or hardware
  input acceptance follows from the QEMU evidence.
- Arbitrary keyboard layouts, key repeat, Caps Lock and accessible application
  interfaces remain with #164 and #169.
- #170 and #226 own the source-blind supported profile, coherent
  install/launch/use/recover workflow and fresh-operator task acceptance.
  Whole-program tranches T3–T7 remain with #166–#170. Native-08 does not close
  the #60 desktop destination or establish a universal desktop.
