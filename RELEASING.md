# Developer Preview 3 source and media

The assembly tool uses the exact commits and filters in its configuration.
It writes a source manifest containing the original and exported tree IDs
and generates a source inventory from each component's provenance data.
A successful reproducibility check compares two independently assembled
source trees. Binary reproduction is a separate check.

The assembly report records component pins, private material findings,
source readiness, and linked-input notice coverage. A release needs every
one of them clear. The export excludes the other-project inputs for the
full integration profile. The adjacent Utils tree keeps the exact runtime
source, Cargo inputs, tests and manual pages. The build checks that
curated tree against the pinned original commit and the source manifest.

For the QEMU operator/core medium, construct and validate the
operator ISO, enrollment ISO and credential-free blank disk. Bind each
to the same kernel, platform and Utils identities and to the exact build
inputs. Run the linked-input notices check for those bytes and include
the corresponding source required by the boot components. The generated
source inventory does not cover links made by a later build.

## Rebuild the boot ISOs

Follow the [core Platform build](README.md#build-the-core-platform-and-ssh-server)
in one extraction of the source archive. Set `REBUILT_PLATFORM` to that
extraction's `platform/` directory. It supplies `sshd.elf`, `absd-fsd.elf`,
`absd-logd.elf`, `fixture-import.elf` and `absd-enroll.elf`.

With the pinned kernel and stock host GRUB tools available, run the media
builder from a second, pristine extraction. Set `FRESH_MEDIA` to an unused
output path. Use `-` for a fresh build.

```sh
python3 -I -B tools/build-preview3-source-media.py . \
    "$REBUILT_PLATFORM" - "$FRESH_MEDIA"
```

The wrapper records the source tuple, the five supplied ELF digests, the
embedded kernel catalog and both ISO digests in `REBUILT-MEDIA.json`. Supply
an existing same-tuple media reference in place of `-` to compare the new
artifacts with its exact worker and ISO digests.

`RELEASE-SET.json` in a staged release set binds the kit, the source
archive and the notice archives to the source tuple. It records no
rehearsal. A rehearsal of an earlier kit does not cover a rebuilt one.

To compare your output, set `REHEARSED_KIT` to the verified, extracted kit
and run both checks.

```sh
cmp "$REHEARSED_KIT/operator.iso" "$FRESH_MEDIA/operator.iso" &&
  cmp "$REHEARSED_KIT/enroll.iso" "$FRESH_MEDIA/enroll.iso"
```

Both checks must succeed to reuse the ISO portion of the rehearsal evidence.
Rehearse a different media set separately.

Rehearse the quickstart against that complete asset set before a
release. Record what was run, including the exact QEMU profile and the
operator's clean restart. The native compiler and host SDK are not part
of this release.
