# Entropy negative-control oracle successor

Lane rdrand-oracle-20261119 (SEAMS 2026-11-19, deck 1b77ab6b wrapper cell).
Submitted for independent review; it is not a new acceptance or native result.

`ssh_absd.py`: old blob `089ce30604efe5cf42e4ff944f3c11c05ce2cd9b`, new blob
`6bc8382bcf2c93e183bef25cce0769f255edcdb6`. Both pin inventories name these exact bytes.
The first submission (`83f183f8bf9eafb86874db5b4da5d9b389e37e85`) was rejected:
it dropped an unterminated last line, so a final frame with the listener or an
FSD READY there went unread.

The no-RDRAND control no longer depends on which process refuses first:
`entropy_refusal()` reads the file server's identity failure and sshd's end
from the kernel's records, sshd's lines only from contiguous init frames, and
trusts raw lines only in a boot whose file server never reached FSD READY
(the NOTICE relay is the one path from sshd to raw serial). A log that
ends inside a line is refused. When sshd refuses itself the boot served, so
the kernel's one end-of-boot summary must count no process left: a relayed
end record is then a second end. Status 7, unchanged files and no host key
or listener are still required. Host
controls: scripts/tests/test_ssh_entropy_oracle.py (cases, --mutants).
