# One True Awk

This private cross-build stages the upstream 20260426 release pinned in
[PIN](PIN). The archive is an explicit offline input. Preserve the exact
Lucent permission and disclaimer from the archive alongside the staged
binary. No upstream source or generated parser is checked into this tree.

Run the recipe with the C kit and POSIX archive built from this checkout
using the existing build-c-kit and build-posix scripts. The host needs
Berkeley Yacc 2.0 20221106 (`byacc`, or name it with `BYACC`) and a host C
compiler. Berkeley Yacc and the host maketab program generate sources that
are then compiled by absd-cc for ABSD. Berkeley Yacc and its parser
skeleton are in the public domain; the recipe refuses a generated parser
that is not a Berkeley Yacc skeleton or that carries Free Software
Foundation terms. The ordinary C kit supplies the math library.

```sh
scripts/build-awk-port.sh awk-20260426.tar.gz /path/to/ckit/kit /path/to/libabsd-posix.a /path/to/fresh-stage
```

The collection builds the same recipe twice and stages the result when
both rounds agree; see the [collection commands](../../docs/PORTS-COLLECTION.md).

```sh
python3 -B -I scripts/ports-collection.py build awk \
    --target x86_64-unknown-absd --kit "$KIT" --distfiles "$DISTFILES" \
    --output "$OUT/awk"
```

The target-specific adaptation omits SIGFPE handler registration. Picolibc
does not supply the upstream FPE codes, and ABSD's shared signal adapter
does not install application signal handlers. Awk's interpreter-level
checks, including explicit division by zero, still run.

Field selection, regex matching, floating-point aggregation, program
files and file redirection have host controls. The target executable and
its link map pass the shared C ELF gate. Guest behavior still needs
verification. The shared POSIX runtime refuses shell-backed operations
through system and popen. File redirections use the caller's existing
filesystem view. General locale support depends on the existing C runtime.

The output is a private stage with an exact source notice. An installed
image, upstream licence treatment in distribution, and guest workflows
are separate review and verification steps. The standing SDK hold applies.


The stock image build runs this same recipe through
`scripts/build-userland.sh`. Keep Berkeley Yacc 2.0 20221106 on PATH and
use the ordinary C kit. The installer checks the gated and stripped pins
in `userland/PORTS.tsv`. The image includes `awk(1)` and the exact licence
at `/share/ports/awk.LICENSE`.
