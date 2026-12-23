# ncurses 6.6 for the ABSD C kit

Build the optional narrow, statically linked developer archive with the
pinned source and a clean C kit from the same platform revision.

```sh
python3 -I cports/ncurses/build.py --source ncurses-6.6.tar.gz \
    --kit /path/to/ckit/kit --output /path/to/new-build
```

Link libncurses.a followed by libabsd-posix.a using the kit's absd-cc.
The bundled `absd-xterm` entry describes the ASCII framebuffer terminal
and also works with xterm-compatible SSH clients using those operations.
SSH forwards the client's actual TERM. A client can install the bundled
entry using `tic` and select it when connecting. The archive also
includes the upstream `dumb` entry for serial-only terminals.

The profile exposes 16 colours, 256 pairs, cursor addressing, scroll
margins, an alternate screen, rendition and application keypad keys.
It supports narrow ASCII. Readiness uses poll on foreground tty stdin.
The input wait samples TIOCGWINSZ at most every 25 ms when idle and
returns KEY_RESIZE after updating the screen. Pending keys remain queued.
The renderer has a fixed framebuffer geometry from firmware. SSH clients
can resize their PTY live.

The archive preserves the upstream licence, terminfo attribution and
build input digests. The package's ARTIFACT.json names the platform and
kit revisions and the hashes of individual files.
