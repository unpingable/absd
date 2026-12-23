# Attended updates of guided VM installations

This development tool handles one A/B pair on a **stopped, standalone raw
VM disk file**. Keep independent recovery media and a tested backup.
Use a private Linux directory with exclusive custody. Shut down ABSD cleanly,
stop the VM and prevent automatic starts until maintenance ends. Do not use
a live file, mounted image, backing chain, linked copy, physical device or
an image managed by another process. Advisory locks cannot ensure exclusion.
The replacement file belongs to the invoking user with mode 0600. Use only
where no other host metadata or inode identity needs to persist.

The operator must approve both pairs and their compatibility, including
application data, configuration, format, credentials and return to A after
writing under B. The tool checks release ABI fields against its compiled
reader. Those fields cannot establish application downgrade safety.
Keep the same virtual storage identity. Use the existing working boot
configuration. Menu additions from the new installer are not imported.

## Inputs

Before maintenance, record the disk and ABSD partition GUIDs and SHA-256 of
the installed EFI loader and A GRUB configuration from a known working boot. For example,
on a stopped disk inspect the GPT with `sfdisk --json "$disk"`. Compare the
ABSD partition with the installed block-partition argument. Use the EFI
partition start in 512-byte sectors for `esp_first`.

The updater checks the protective MBR, both GPT headers and tables,
the declared usable range and the EFI and ABSD partition types. If these
checks fail, stop and inspect the disk against your backup. The updater
does not repair partition metadata.

Record both GUIDs even when two installations started from the same ISO.
The `fs=` value in the updater report can be identical across those
installations. It checks continuity within one update. It cannot select
a disk. A byte-for-byte clone also duplicates the GUIDs, so keep clones
detached and establish which copy you intend to maintain before proceeding.

```bash
set -eo pipefail
mtype -i "$disk@@$((esp_first * 512))" ::/EFI/BOOT/BOOTX64.EFI | sha256sum
mtype -i "$disk@@$((esp_first * 512))" ::/BOOT/GRUB.CFG | sha256sum
```

Retain both original digests for every action including rollback. Never
regenerate them from a suspect or already switched disk. Obtain both native
install PLAN.json digests from trusted build evidence. Each plan must bind
its MANIFEST, kernel and platform revisions. Supply the retained B installer
ISO or the complete B operator image and B installed ELF from that build.
Keep those immutable inputs
available for recovery, including checks and return to A. Digests establish
correspondence with the operator's inputs. They do not authenticate a publisher.

## Build and run

From the platform root, use a host Rust toolchain with locked dependencies,
Python 3.11 or later, GNU cp and mtools. Build from outside the checkout
to avoid the target OS Cargo configuration. Set the variables below to your
recorded values and paths. The disk directory needs room for a private copy
plus one filesystem region. Keep host storage reserves and allow memory for
two filesystem regions and working buffers.

For a portable ABSDINS2 image, replace the argument pair
`--kernel "$installed_elf_b" --image "$operator_image_b"` below with
`--iso "$installer_iso_b"` for all actions. Keep both external plans,
their trusted hashes and both manifests. The updater checks the ISO
against B's plan and reconstructs the sparse system image in a private
temporary directory beside the stopped disk. Allow another 2 GiB plus
the kernel there and memory for the ISO and payload. Both reconstructed
files must match the original build hashes before the disk is opened.
If the ISO carries a different installer kernel, use the original pair.

```bash
repo=$PWD
(cd .. && cargo build --locked --release --manifest-path "$repo/tools/installed-upgrade/Cargo.toml")
update() {
    python3 "$repo/scripts/installed_upgrade.py" "$1" "$disk" \
        --worker "$repo/tools/installed-upgrade/target/release/absd-installed-upgrade" \
        --disk-id "$disk_guid" --root-id "$root_guid" --loader-sha "$loader_sha" --boot-sha "$original_grub_sha" \
        --old "$plan_a" --old-sha "$plan_a_sha" --old-manifest "$manifest_a" \
        --new "$plan_b" --new-sha "$plan_b_sha" --new-manifest "$manifest_b" \
        --kernel "$installed_elf_b" --image "$operator_image_b" "${@:2}"
}
update stage
update check
```

Stage installs a complete second release and SLOT_B.ELF while keeping A
selected. An occupied B slot stops staging. Check requires both complete
trees and kernels and reports the matched selection. Reboot A to verify it
still works, then shut it down cleanly. Use `update activate` and
`update check` before booting B. Verify the running kernel and served tree,
your work, local applications and SSH access. After clean shutdown use
`update rollback` and `update check` to return to A. Both actions retain
current work and current authorization. Restoring a backup rewinds them.

## Optional wired port preference

Use the original automatic menu digest throughout. For an upgrade from
automatic A to a B kernel tested with the installed `net-prefer` option,
use the following in place of the ordinary activation and rollback commands.
Set `kernel_b_sha` to the independently verified SHA-256 of the B installed
ELF. Confirm that exact kernel boots with the option before approving it.
Older kernels can refuse the entire boot entry. The digest binds your
approval to a kernel and cannot prove that the kernel supports the option.

```bash
mac=02:12:34:56:78:9a  # substitute your port's lowercase unicast MAC
update activate --set-port "$kernel_b_sha/$mac"
update check --expect-port "$mac"
# After testing B and shutting down cleanly, restore the original A menu.
update rollback --expect-port "$mac" --set-port auto
update check
```

The preference stays in the installed boot entry across restarts. Both
processor choices use it. It ranks linked candidates and does not authorize
a device. Record the MAC with your maintenance inputs. Supply
`--expect-port` whenever the existing menu has a preference, including
during staging. Omit it for an automatic menu. When switching kernels
with a preference, explicitly choose automatic selection or approve the
new kernel and address. To change only the choice on an already selected
B, run activation again with the current expectation and desired setting.
A rollback to automatic removes the setting. Reapply it on the next
activation if desired.

## Interrupted maintenance

All mutations occur on a private copy. The tool syncs the verified file,
renames it over the original and syncs the containing directory. No normal
intermediate step exposes a crossed pair. After interruption, stop any
remaining worker before retrying. Inspect the named disk with `update check`.
If B is absent and the original A installation is intact, repeat stage.
If both trees and kernels are intact but selection is mixed, explicitly
choose activate or rollback and check again. Never boot leftover
`.absd-prepare-*` copies. Treat them as sensitive until securely retired.
If an input is missing, a digest fails or a dirty shutdown prevents
maintenance, recover the matching inputs or use independent recovery media.
Do not override the write guard. The filesystem worker may report a failed
invariant on invalid input or insufficient space. An unsuccessful run after
rename requires readback before any further decision.

This is a two-release rehearsal. It has no automatic fallback, third-slot
recycling, firmware changes, physical power-loss guarantee or schema migration.

## Scope of readback

Both plans must agree on the EFI loader template. The installed boot
arguments must match except that B may add support for an optional
`root-probe` field. An upgrade keeps the original menu and location hint
if present. It never invents one for an existing installation. Keep using
the original boot digest. A changed location in the menu invalidates it.
A system installed with the field needs a kernel that understands it.
The two recognized installer menus share one default command. The installed
loader is personalized, so the tool checks its original installed digest
separately. It preserves the existing firmware setup and original installation
record. It does not install new BIOS boot code or test firmware behavior.

The tool compares file contents, serials, read-only flags and modification
times outside the intended changes. It does not compare directory-only
metadata, verify an application's private schema, or prove which code a
machine executed. Treat candidate output as diagnostics. Require successful
exit and the final publication message for a write, then independently
check and boot. An independent backup remains necessary because publication
replaces the raw file and both slots share user state.

## Rehearsing interrupted writes on a disposable file

The default procedure above replaces a file atomically. For the separate
interruption experiment, keep the VM off and under exclusive control.
Only use an unmounted, disposable standalone raw file and the guided
FAT32 layout. Keep independent recovery media and a verified backup.
This experiment assumes complete 512-byte sector writes, working flushes
and one writer. It cannot establish safety on a physical disk.
While fenced, the installed EFI loader is still present. In the tested
OVMF guest, automatic startup stopped at a GRUB prompt. This is not an
access control. Do not continue manually from that prompt. Stop the VM
and recover the file from the host.

With the same variables and update function, export one transition at a
time to a new private file. Keep that file outside the guest on durable
storage. It contains sensitive old and new data. Record the digest printed
after successful preparation independently. Never trust a digest computed
from a file recovered after a preparation failure.

```bash
update stage --export-copy "$delta"
# Set pin to the sha256 printed by successful preparation.
offline() {
    python3 "$repo/scripts/installed_copy.py" "$1" "$disk" "$delta" --sha256 "$pin"
}
offline inspect
offline finish
update check
```

Export checks the existing pair and the prepared destination. Export leaves
the installed file alone. Allow up to 512 MiB extra for the change file
(at most 253 MiB of changed sectors),
plus the normal preparation space. Every inspection reads the whole disk.
The experiment requires mtools including mshowfat and the same device
and inode numbers during ordinary operation. Do not move or replace the files.

If the host filesystem identity changes during an outage, establish
exclusive custody of the intended recovery copy separately. Retire the
original from use. For a fenced file only, append `--recover-copy` to the
installed_copy.py command for inspection and recovery. The exact fence
and both reconstructed disk digests must still match. Never run the original
and a recovered copy as independent instances. Once the fence is gone,
use the normal installed upgrade check or verify the original backup.

On interruption, stop any surviving writer, then use `offline inspect`.
`before` means the original contents are intact. `fenced` means the
BOOT directory is temporarily empty. Keep the guest stopped and either
run `offline finish` or `offline restore` to return to the source bytes.
`after` means the new bytes are present. Repeat `offline finish` to sync
them if the previous finish did not report success. Verify the pair
before booting. After a port change pass the new `--expect-port` to
`update check` or omit it for automatic selection. For a restored source
without B, compare the original
backup and repeat the normal staging procedure. On any unexplained
mismatch stop and use independent recovery. Never edit the receipt.

Use a fresh export for activation and each subsequent change. A completed
transition cannot be undone with restore. Use rollback on the current data.
After successful verification retire the old change file under the same
custody rules as a disk backup. Do not reuse a previous update after boot.

## Advancing a stopped VM to another pair

After a successful A to B upgrade, verify B with the original pair and
keep a tested independent backup. Use this operation only when you are
ready to give up the A boot slot. By default it keeps A's installed files. Insufficient space stops preparation.

Use the same standalone raw VM procedure with B as the old plan and
manifest and C as the new plan, manifest and media inputs. Keep the original
normalized A boot configuration digest, GUIDs, loader digest and actual
current port preference. Use the following action in place of stage.

    update advance --retire-kernel-sha "$original_A_kernel_sha256"

Take the retiring kernel digest from the approved A plan. The tool requires
B selected and the same installed menu template. Inside the unpublished
copy it moves B into the first boot slot, stages C in the second and leaves
B selected. Check the B/C pair before activation. Rollback now returns to B.
The previous A/B pair remains in effect if preparation fails before rename.
After an uncertain rename, check both possible pairs before deciding.
This operation does not support export or physical disks.

When the installation cannot hold three complete releases, explicitly
retire A's platform alongside its kernel. Use the original A plan,
independently retained plan digest and matching manifest.

    update advance --retire-kernel-sha "$original_A_kernel_sha256" \
        --retire-plan "$A/media/PLAN.json" --retire-plan-sha "$A_PLAN_SHA" \
        --retire-manifest "$A/neutral/MANIFEST"

Only this operation removes A's exact verified release files and their
empty directories in the private copy. Unknown children, changed files,
a mismatched kernel or either live release as the target stop publication.
Keep the original backup. This frees logical space and does not securely
erase the old bytes.

## Rehearse on an offline copy

For a stopped, clean, standalone installation with only slot A in use,
replace the initial stage command in the example above with

    update rehearse-update --boot-check "$adapter"

Use only a private test installation and trusted local adapter. The copy
includes identities, keys and user data. Keep it isolated from real networks,
disks and services. Do not run the source installation during the rehearsal.
Allow space for a full extra disk as well as the ordinary update scratch.
No export, retirement or port change is supported by this operation.

The updater locks the original and compares its bytes before and after.
It stages and activates B on a private copy, checks that copy, runs the
adapter, checks the stopped disk again and repeats with A after rollback.
It never copies results back. A failed check stops the run. Temporary
files are cleaned on ordinary exit and handled interruption. After a host
crash check for a surviving VM before retiring private rehearsal files.

The executable adapter receives the absolute clone path, expected release
and fresh result path. It must start only the clone, observe the actual
running pair, test configuration and current credentials, run the selected
application and compare saved work, then stop the VM before returning.
It writes a JSON object containing the observed release in `release` and
booleans `isolated`, `configuration`, `authority`, `application`, `data` and
`shutdown`. Only true for every check passes. The adapter runs with the
host operator's permissions. Its observations are trusted and must be
independently verified for the workload. The updater itself cannot attest
to the VM's isolation or what an application did.
