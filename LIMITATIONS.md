# Known limitations of Preview 5

These limits apply to the [installed candidate](CAPABILITIES.md). Keep
an independent copy of valuable work and use a disposable virtual disk.

## Installation and hardware

- Fresh installation erases the selected disk's partition information
  and data areas. Remaining sectors can still contain old data.
  Installation is unsuitable for secure erasure or preserving another OS.
- The installed example ran under x86-64 QEMU/KVM using UEFI, SATA,
  USB keyboard, VGA and E1000. It establishes neither physical device
  support nor behavior across arbitrary topologies. No in-place migration
  from Preview 4 or downtime-free upgrade was exercised.
- Device memory isolation may be reduced. Read the installer warning.
  When isolation is required, select **Require device memory protection**
  and respect a refusal. During the observed shutdown, network adapter
  controls and bus mastering were off but completion of outstanding
  network DMA was unconfirmed.

## Files and recovery

- Setup allocates a 2 GiB state partition. A larger target does not
  automatically enlarge it. Check `df` before importing files or building.
- Fresh Documents history defaults to 64 entries and 8 MiB including
  metadata. Automatic versions expire. Named ones take space until removed.
  Saving an old version can fail and block a change. Deleting a file can
  leave earlier contents in history. Keep secrets out of tracked folders.
- Save editor buffers before `sync`. A clean power cycle demonstrated
  persistence. Abrupt loss can discard recent work. The recovery prompt
  cannot fix arbitrary corruption. Safe mode still requires authentication
  and a usable disk. One interrupted shutdown reached a successful login through
  `recover`. This exercise did not cover failed validation or power loss
  during a write.

## Sessions, networking and software

- One operator can use multiple sessions. Access depends on the handles
  and rights granted at startup. There is no Unix user or permission model.
  The ordinary accounted profile limits each session to eight processes
  including its shell, eight file-server leases and 24 pipes.
- Only one network adapter is selected at a time. SSH starts off.
  The isolated [installation example](INSTALLATION.md) has no external
  route. A DHCP lease, trust-store listing or DNS answer alone cannot
  establish that any particular download works. Internet transfer,
  enrolled SSH and SFTP require a suitable network and separate checks.
- The HTTPS client needs an explicit content length up to 4 MiB.
  The direct command rejects redirects. A [two-stage download](OPERATOR.md#download-a-release-asset)
  allows one empty HTTP 302 to an explicitly permitted HTTPS host.
  Oversized headers and chunked responses fail. Plain HTTP is
  unauthenticated. Use a trusted second channel for
  expected digests. Keep TLS checks enabled.
- Packages are unsigned local archives with explicit compatibility and
  authority declarations. There is no automatic download, publisher
  authentication or dependency resolution. Rolling back a selection
  doesn't undo a program's changes to files.
- The resident C compiler targets static ABSD executables. No general
  Linux binary compatibility, POSIX conformance, self-hosted OS build
  or separately downloadable host SDK is implied.

## Display, input and optional applications

MWM provides a keyboard-driven shell and a line editor. It uses US HID
keys and a limited terminal. Only the editor resizes. A manager restart
can keep attached clients alive. A lost graphical session loses unsaved
buffers. Startup refusal and forced whole-session revocation were outside
the observed recovery.

Arecibo, native and Linux-personality Doom, DOS games and Quake are
absent from this base installation. Game executables, compatible data
and any required runtime must be obtained separately under their own
terms. The sound interface alone establishes neither audio playback
nor physical device support. Do not assume mouse input or scaling.
