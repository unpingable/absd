# Frozen SSH helper: TMPDIR matrix successor

The integration steward assigned this exact pin correction on 2026-11-07
at 10:05 UTC for absd-coord #176. The accepted development platform
`8eb12a2eb672097b8fc85ae60458b310c3192d6f` already contains the TMPDIR
matrix steps; this change updates their stale frozen-source metadata.
Independent review and steward integration are required before landing.

## Exact identities

- File: `scripts/ssh_absd.py`.
- Previous Git blob: `56bf45d31994c8836326eac28f04e8fc6a1b3e49`.
- Current Git blob: `7f3f6a084468c92e34df008a9678db8bd8ba7821`.
- Current content SHA256: `8edc09925cad6a7f2c735fb287cb93e5929ebd3b4d47278f415cf062c46b7d1e`.
- `git diff` between those two blobs has SHA256
  `045a2877b507dadc2a360f0bee324bd056d8c153671a228fbc80e21bf00d60dd`.

The entire difference is five added lines at the start of the SSH shell
matrix's existing `try` block:

```python
            for line, reply in ((b"sshtest tmpdir", b"TMPDIR OK"),
                                (b"TMPDIR=/ssh sshtest tmpdir-refused", b"TMPDIR REFUSED OK")):
                self.step(matrix, term, line + b"\r",
                          line + b"\r\n\x1b[?2004l" + reply + b"\r\n" + self.pty_prompt,
                          "session TMPDIR is inherited without broadening filesystem rights")
```

These are the accepted #176 positive session-TMPDIR and refused `/ssh`
TMPDIR checks. No existing line was removed or changed. The storage-fence
logic, session authority, other matrix assertions and historical fixtures
are unchanged. This correction does not modify the SSH helper itself.

## Disposition and verification

Advance only the SSH helper's exact whole-file blob in the frozen checker
and its independent control inventory. Keep every other pin and historical
fixture unchanged. The checker still refuses missing, modified and old
sources; no wildcard or additional diff allowance is introduced. Its
whole-file identity purpose therefore remains intact for this reviewed
successor. This is a source-boundary check, not runtime acceptance evidence.

Before correction, the real checker rejects the current SSH blob, and the
control suite fails during setup for the same mismatch. After correction,
run the real checker and its existing structural mutation controls:

```sh
python3 -B -I scripts/check-storage-fence-frozen.py
python3 -B -I scripts/test_storage_fence_frozen.py
```

Keep the original failures and successor results separately. Historical
qualification verdicts and compiled-product identities are unchanged.
