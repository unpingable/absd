# Accounted Linux construction example

Build from the platform root after staging the project's Rust library and
Utils inputs. Pass the matching kernel checkout and a fresh output directory.

```sh
sh scripts/build-linux-personality.sh ../kernel /path/to/fresh-stage
(cd /path/to/fresh-stage/native && sha256sum -c ARTIFACTS.sha256)
```

Install `linux-personality` as an accounted shell application and put the
separate `linux-accounted-fixture` on the filesystem. On the managed
graphical console, use `graphical linux-personality /path/to/linux-accounted-fixture`.
The example opens the image through its own filesystem grant and explicitly
gives its active Session to the supervisor. The foreign process receives
only its declared mappings and stack. The fixed-address test ELF exercises
getpid and exit.

For a static Linux video application, use
`graphical linux-personality --read /share/game/data /bin/game <arguments>`.
`--read` grants one regular file read-only, using its exact normalized path.
Omit it for a program that needs only the virtual devices.

The foreground profile offers `/dev/tty0`, `/dev/fb0` and
`/dev/input/event0`. It supports one VT, a packed XRGB8888 mode up to
640×400 and pollable keyboard events. A shared fbdev mapping is private to
the Linux address space and is sampled by the supervisor while the child
is parked at a syscall. A transition from KD_GRAPHICS to KD_TEXT returns
the Session to the shell. A later graphical invocation starts a new
Session. The build enables `/dev/input/mice` when the accompanying
Session runtime exposes relative pointer input. This endpoint encodes
three-byte PS/2 mouse packets. On the earlier runtime, opening it returns
ENODEV.

Each intercepted syscall has one 5,000-tick budget for child memory
access. Frame sampling and syscall handling share it. Each new request
gets a fresh budget so an interactive session can continue.

With the foreground PCM runtime, Linux programs can open one write-only
`/dev/dsp` descriptor. It submits to the planner-selected output through
the supervisor's graphical Session. It accepts S16_LE stereo at 48 kHz.
The supported ioctls are SETFMT (including AFMT_QUERY), CHANNELS, SPEED,
SETFRAGMENT and GETOSPACE. Fragment hints specify a positive count and a
power-of-two fragment size from 256 to 4096 bytes, with a total of at most
4096 bytes. GETOSPACE reports that write window. Output availability can
change at submission time. Write whole four-byte stereo frames, up to the
current window. Backpressure returns EAGAIN or a short count for periods
already accepted. Pace retries in the application. Unknown ioctls return
ENOTTY, bad values or sizes return EINVAL, and inaccessible buffers return
EFAULT. Missing or retired playback returns ENODEV. Closing the descriptor
discards its settings. Releasing or revoking the Session stops playback.

The single-process profile supports mprotect on backed declared regions,
including GNU libc's RELRO transition. Pages can become read-only or
inaccessible. Write access requires a writable declaration and execution
requires an executable image declaration. Requests combining write and
execute are refused. The matching low-region kernel applies the live page
permissions before resuming the parked Linux child.

Anonymous mappings are backed atomically within the declared anonymous
window and the child's frame account. Releasing a mapping returns its data
frames. Later mappings use fresh addresses within the window. Linux thread
creation, signal delivery and arbitrary filesystem access are
outside the implemented syscall set.

In a diagnostic kernel with `low-region,frame-admission-v0,spawn-image-rollback-test`,
use `graphical linux-personality --census /path/to/linux-accounted-fixture` to
check the legacy refusal, mapped and idle frame counts, three injected
construction failures and reclamation on wait. Keep competing allocations
out of that diagnostic boot. Use `--revoke` with the same fixture to leave
it running after its first syscall. Interrupt that launch with Ctrl-C and
correlate the reported child and supervisor with the kernel's bound end
records. The fixture has a separate timeout for an absent interrupt.
