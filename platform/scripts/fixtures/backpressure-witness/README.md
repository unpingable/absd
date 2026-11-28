# Backpressure observation fixture

This executable belongs to the SSH test apparatus. It is built separately from the stock product with its own Cargo lock and output directory. It uses inherited input/output handles and ordinary session files; it needs no Diagnostics grant.

Arguments are `boot nonce first-marker second-marker byte-count`. The host prepares and acknowledges two distinct empty marker paths. Boot, nonce and the second challenge contain only ASCII letters, digits, underscores or hyphens. The maximum output is 4,000,000 zero bytes.

Only an actual timed-write timeout with bytes remaining produces a `blocked` record. After the first record the fixture reads a new challenge on its original stdin, then must time out another write before publishing the second record. The host drains output only after validating both records around one successful management probe. The observations bracket that probe; they do not measure uninterrupted blocking or a heap bound.

A producer that finishes without either required timeout records `unblocked_complete`, which the host treats as INDETERMINATE. Files must be empty before publication and each phase is written once. Host acquisition may wait for empty or partial records under one deadline; complete invalid records are final failures. Original bytes are evidence and must be retained before another consumer can alter shared output roots.

The Linux backend uses nonblocking writes and retries the actual write at its deadline. It exists for offline real-pipe controls. The ABSD backend calls the pinned runtime's existing `write_within` and `read_within` APIs. Native use requires a separately recorded source, lock, toolchain, staged sysroot and ELF identity plus independent review.

Build with `scripts/build-backpressure-witness.sh /absolute/fresh/output` from the source checkout, using its prepared sysroot or `ABSD_STAGED_SYSROOT`. The helper writes a separate ELF and `BUILD.json` with hashed source/sysroot inputs. The normal SSH runner invokes this builder even when product rebuilding is skipped, then supplies `--backpressure-fixture` to the ABSD target. Direct matrix callers must provide that argument explicitly.

The native challenge read allows 120,000 guest ticks (approximately 120 seconds on the stock PIT). The host enforces one absolute acquisition deadline across preparation, markers and management. This avoids imposing a short guest timer on a remote management round trip.
