# Release acknowledgements

Licences of third-party code that ABSD releases link require these sentences
in the release documentation. This file is their canonical source: release
notes and published release documentation copy them from here, verbatim.
Naming an organisation acknowledges its work; it does not imply that the
organisation, the University or its contributors endorse ABSD.

## Picolibc

Required by the Picolibc 1.8.12 licence texts LicenseRef-picolibc-Other-16
(Cygnus Support), LicenseRef-picolibc-UCB-1 and LicenseRef-picolibc-UCB-2
(University of California, Berkeley), as accepted by the owner on 2026-10-29
(`provenance/config.toml` `[[licence_policy.accepted]]`,
`provenance/obligations.toml` LIC-PICOLIBC-NOTICES):

This product includes software developed at Cygnus Support, Inc.

This product includes software developed by the University of California, Berkeley.

This product includes software developed by the University of California, Berkeley and its contributors

They apply to every release whose binaries link Picolibc: the operator
image's C userland ports (the members `c/picolibc/PROVENANCE.tsv` lists) and,
once #121 is cleared, the native C development image and the host SDK (scope
extended by the owner on 2026-11-12). The notices themselves travel in the
image: `c/picolibc/NOTICES.txt` for the ports, and
`/share/absd-clang/NOTICE` with `notices/picolibc/` for the native C image.

## Henry Spencer regular expressions (native C image)

The native C image's tools (`cc1-fe-o0`, `llc`, `lld`) link LLVM's copy of
Henry Spencer's regular-expression library, whose licence asks that credit
appear in the documentation and that altered versions be marked:

This software includes regular-expression code written by Henry Spencer
(Copyright 1992, 1993, 1994 Henry Spencer), derived from software contributed
to Berkeley by Henry Spencer. It is an altered version: OpenBSD libc/regex as
adapted by the LLVM project.

The full notice is in `/share/absd-clang/notices/llvm-support/NOTICES.txt`.

## What the licence gate checks

`provenance/config.toml` names this file as
`[licence_policy] acknowledgements_document`. `scripts/provenance.py check`
reads it: each acknowledgement an accepted licence requires must be one line
of it, exactly, or the distribution fails. Edit the sentences above only
together with the acceptance that requires them.
