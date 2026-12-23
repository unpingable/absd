# Sources and notices for absd-games

The package carries the complete leading notices in `BSD-NOTICES`, the
Berkeley rescission letter in `BERKELEY`, and the C kit's runtime notices.
The two FreeBSD revisions came from the local `freebsd-src-t3.git` mirror.

- [Current FreeBSD source pin](https://cgit.freebsd.org/src/tree/?id=58f13a881f1727addf42d6930eeec7caba9aefce) (M).
- [Last FreeBSD games tree before removal](https://cgit.freebsd.org/src/tree/games?id=e05f78b8316cc4c48131cbc9093827a26f204680) (H).

| Program | Pin and upstream files | Licence |
| --- | --- | --- |
| fortune | M `usr.bin/fortune/fortune/{fortune.c,pathnames.h}`, `usr.bin/fortune/strfile/strfile.h` | BSD-3-Clause |
| strfile | M `usr.bin/fortune/strfile/{strfile.c,strfile.h}` | BSD-3-Clause |
| unstr | M `usr.bin/fortune/unstr/unstr.c`, `usr.bin/fortune/strfile/strfile.h` | BSD-3-Clause |
| wump | H `games/wump/wump.c` | BSD-3-Clause after the Berkeley rescission, original wording retained |
| arithmetic | H `games/arithmetic/arithmetic.c` | BSD-3-Clause after the Berkeley rescission, original wording retained |
| number | M `usr.bin/number/number.c` | BSD-3-Clause |
| morse | M `usr.bin/morse/morse.c` | BSD-3-Clause |
| primes | M `usr.bin/primes/{primes.c,primes.h,pattern.c,pr_tbl.c,spsp.c}` | BSD-3-Clause, plus BSD-2-Clause for Colin Percival's `spsp.c` |
| factor | M `usr.bin/factor/factor.c`, `usr.bin/primes/{primes.h,pr_tbl.c,spsp.c}` | BSD-3-Clause, plus BSD-2-Clause for `spsp.c`. Uses upstream's unsigned 64-bit path |
| caesar | M `usr.bin/caesar/caesar.c` | BSD-3-Clause |
| pom | M `usr.bin/pom/pom.c` | BSD-3-Clause |
| banner | M `usr.bin/banner/banner.c` (including glyph table) | BSD-3-Clause |
| random | M `usr.bin/random/{random.c,randomize_fd.c,randomize_fd.h}` | BSD-3-Clause for `random.c`, BSD-2-Clause for Sean Chittenden's helpers |

The July 22, 1999 University of California letter appears in FreeBSD's
`COPYRIGHT` at H. It removes the advertising clause for the Regents'
BSD files. The other conditions and original notices apply. Each file
is preserved byte for byte in `upstream/`; the separate patch directory
contains the changes applied for this port.

## Fortune data

`fortunes` is a five-entry selection from H `games/fortune/datfiles/fortunes2`.
The entries are three traditional maxims (the first unattributed and two
in common Aesopian forms) and two historical Benjamin Franklin quotations.
The short maxims are traditional expressions. The Franklin texts are public-domain originals from
[Poor Richard for 1737](https://upload.wikimedia.org/wikipedia/commons/9/91/The_prefaces%2C_proverbs%2C_and_poems_of_Benjamin_Franklin_-_originally_printed_in_Poor_Richard%27s_almanacs_for_1733-1758_%28IA_b24879381%29.pdf#page=90)
and [Rules for Reducing a Great Empire to a Small One](https://www.gutenberg.org/files/48138/48138-h/48138-h.htm).
The selection preserves the short upstream attribution lines. The other
collections and the offensive sets were excluded. The upstream software
notice does not establish rights for the rest of the historical text.

`absd` contains the two project-authored entries supplied by the owner for
#355 round 2 on 2026-12-13. They are licensed under Apache-2.0 on the same
terms as the platform.

`unix-disc-horse` contains 60 original entries commissioned for ABSD, three
specimens supplied by the owner for #355, and one entry added in the owner's
discussion on 2026-12-14. The collection uses the same Apache-2.0 terms and
packaged `APACHE-2.0` notice as `absd`.

This port's `strfile` generates `absd.dat`, `fortunes.dat`, and
`unix-disc-horse.dat` from their respective text files at package build time.
