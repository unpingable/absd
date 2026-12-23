# Validated artifacts: one digest from validation to publication

The rule is in `scripts/validated_artifact.py`. It covers every boot ISO
the platform ships:

- the operator ISO (`operator_image.py build`);
- the release's served, selection and importer ISOs (`release.py build`);
- the deterministic rebuild from `media.py operator-image`;
- `installer.iso` (`native_installer.py`);
- the maintenance ISO (`maintenance-native.py iso`);
- the selection cache a release install publishes (`select.toml` takes the
  digest the selection build validated, or the release manifest's record).

The rule has four parts:

1. **Validate exactly what you write.** The producer reads the built ISO
   once. It validates those bytes against the boot contract:
   - the exact GRUB command sequence;
   - for importer templates, `boot/batches.bin` byte-equal to the selected
     batch input;
   - for the maintenance ISO, the RAM module's recovered source digest
     equal to the selected source;
   - for the installer, `grub.cfg`, `installer.elf` and `payload.bin`
     byte-equal to the generated ones.

   The producer then hashes and writes those same bytes. No step obtains a
   trusted digest by reopening a path.
2. **Records take the validated digest.** MANIFEST, the release manifest,
   the media receipt, `PLAN.json` and `SHA256SUMS` record the digest that
   was validated. They never record a fresh hash of whatever the path
   holds when the record is written. The operator build writes
   `<iso>.validated-sha256` beside its staged copy. The release build
   passes `--validated NAME=SHA256` to `release_manifest.py`.
3. **Admission comes before publication.** Each copy writes the bytes it
   read and re-hashes the destination. A copy is admitted only if the
   destination matches the validated digest; on a mismatch the producer
   refuses.
4. **A final readback runs before success.** Each producer re-hashes every
   recorded file against its record before printing `BUILT`. This
   readback is extra evidence. It is not a substitute for admission.

**Member records.** The release manifest's member records
(`artifacts.iso`, `artifacts.kernel`) come from the ISO bytes read once, by
way of a private snapshot. They never come from a second read of the
release path.

**The media receipt's replaced ISO.** `replaced_grub_mkrescue_iso_sha256`
names the operator ISO that `media.py` read and checked before replacing it.
That check covers the MANIFEST binding, and its kernel and `grub.cfg` must
be equal to the validated rebuild's. The operator build's own staged
validation does not cross the subprocess boundary; MANIFEST is what
carries it.

**Out of scope.** A file can still be swapped after the final readback,
when no step of the producer consumes it any more. Every consumer checks
the bytes it uses against the record: the release manifest
(`Release.verified_copy`), MANIFEST and the receipt (`operator-validate`,
`operator-boot`), or the `PLAN.json` pins. Such a swap is therefore
refused when the bytes are used, not when they are published.

**The build-tree lock.** `make durable-iso` writes fixed paths in the
kernel checkout. Every producer here takes an advisory exclusive `flock`
on `build/.durable-build.lock`. It holds the lock from clearing those
outputs until it has read Make's result. `media.py` holds the lock through
`operator_image.py` and its rebuild's read of `iso-0`, and passes the
locked descriptor down to it.

The lock keeps cooperating builders from interfering with one another. It
is not protection against an arbitrary writer that does not take it. Bytes
from such a writer still face the boot-contract check, but the producer
has not established where they came from.

**The lint.** `scripts/check-validated-digests.py` runs in `check-all.sh`.
It is a regression tripwire, not a data-flow guarantee. It fails on any
file hash in the shipped-media producers that has no allowlist entry
naming its site and its reason. It sees:

- hash helpers, including under import aliases;
- `hashlib` over a read, or over a local of the same function bound to one;
- `sha256sum` commands, inline or in a local list;
- calls of functions in those scripts, or in any module they import, that
  return digests.

The allowlisted reasons are:

- the hash helper itself;
- a non-ISO file;
- a sidecar;
- the disk IMAGE;
- an observation against an existing record (including the reconstruction
  comparison);
- the final readback.

Entries are keyed by file and function, with an exact count. OPAQUE
exceptions must carry a reason and must name a real function that still
hashes a file. The self-test reapplies each fix from the R6/R7 reviews in
reverse, and each refactor the R8 review used to evade the lint. The lint
must refuse every one.

The lint has inherent limits:

- **A count-preserving retarget passes.** If an allowed site is changed to
  hash something else, the function's count is unchanged and the lint
  cannot tell. Review of the changed lines is the control for that.
- **It does not follow data beyond one function's locals.** Flow through
  attributes, containers, instance methods or mutated arguments is not
  traced.
- **It cannot see a copy made without hashing.** The final readback covers
  such a copy only when the record carries the independently validated
  digest.

A review of this rule checks the allowlist, OPAQUE and the self-test cases,
and reads any changed allowlisted site.
