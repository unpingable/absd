# Guided ABSD installation

## Install from the boot menu

Installation and first boot were checked in QEMU, using the default
DHCP setting. Physical hardware is unqualified.

1. Boot the installation media and choose **Install ABSD**. At `install>`,
   type the number after `Found disk` and press Enter. For disk 1, type `1`.
   The **Select disk number** prompt also accepts
   `install 1` and `install disk 1`. Neither selects a partition. Up to eight
   partition entries appear below each disk when the layout is readable.
   Use `devices` to see the list again. Check the model, size and serial. If there is no serial,
   check the displayed controller and port or namespace. Back up the disk
   before continuing.
2. On [`--local-setup` media](#local-setup-media), enter a local password
   twice. Use 15 to 128 printable ASCII characters, including at least one
   non-space character. Spaces count, so you can use a phrase. Use Backspace
   to delete one character or Ctrl-U to clear the current line. Press Esc
   at a password prompt to return to disk selection.
3. On local setup media, leave the network on automatic IPv4 (DHCP), or
   before confirming type `offline` to turn it off. For a static address,
   type `net IP/bits` with your IPv4 address and a prefix length of 1 to 30,
   for example `net 192.0.2.10/24`. For a route beyond the local network,
   type `gateway ROUTER` with your router's IPv4 address. Each successful
   `net` command clears the gateway. Type `net dhcp` to return to automatic
   setup.
   At the review prompt keep the proposed computer name (`absd`) or type
   `hostname lab-1` with a name of up to 22 characters. Use letters and
   digits, with hyphens inside labels and dots between labels. Check the
   updated name before confirming. To correct it, repeat the command.
4. Read the summary and wait for **Type yes to erase disk N and install ABSD.**
   Only type `yes` if the named disk is the one you intend to erase.
5. When installation finishes, remove the installation media and restart
   from the disk. The installed entry selects eligible CPUs automatically
   (`smp-operator=auto`). If the screen says that a processor did not start,
   restart and choose **ABSD with one processor** in the boot menu, which waits
   five seconds. On a fresh local setup, sign in with your password.
   Remote sign-in (SSH) starts off even with a DHCP lease. You can
   [enroll an SSH key locally](LOCAL-CONSOLE.md#enabling-ssh-after-local-installation)
   or use the [local console](LOCAL-CONSOLE.md) for commands, saving files
   and trying the C compiler.

### Safe mode on guided installations

Choose **Safe mode (local login, network off)** for one boot when a network
setting or login script interferes with normal work. The usual processor
selection, disk checks, recovery fences and local password still apply.
Ethernet, remote sign-in, graphical sessions and automatic loading of
`/home/operator/.profile` are skipped. Use `health`, `config show` and
`cat /home/operator/.profile` to inspect the installation. For a broken
login script, move it aside to an unused name, for example
`mv /home/operator/.profile /home/operator/profile.saved`. Use `reboot`
to return to normal startup. Keep the saved file until you have reviewed it.
If the disk needs recovery, follow the recovery prompt first. Safe mode
cannot replace a working kernel, storage, local input, display or credentials.
Rotating the installed kernel retains older menus without this choice.

The installer discovers disks at boot. Drive eligibility and isolation
requirements are described in the kernel's `docs/hardware/PORTABLE-INSTALL.md`.

## Build guided installation media

Use the served kernel and its verified operator image and MANIFEST. From this repository run

```sh
python3 -I scripts/native_installer.py --kernel "$kernel" --kernel-sha256 "$digest" --kernel-repo "$repo" --operator-image "$image" --authorized-keys "$public_key" --boot-line physical --out "$new_directory"
```

Use a kernel implementing ABSDINS2 and dma-contain=storage. Physical media take no target arguments. They show the supported disks and require an explicit yes for the displayed identity. The minimum is 4,720,673 logical sectors of 512 bytes. The installed GRUB configuration in the payload is a template. Use the matching kernel and builder. The extended ABSDINS2 header records both the root and embedded GRUB search offsets. Before erase, the installer reports which source it used for the new public disk names. If CPU RDRAND is unavailable or unreliable, the installer hashes timing, clock, disk and payload observations instead. The installer writes both GPT copies, the root boot argument, both FAT32 boot sectors and the loader search value. Reboot preserves those values. Disconnect cloned media or media with colliding FAT serials before boot. Read the kernel's docs/hardware/PORTABLE-INSTALL.md before use. The historical exact-disk pilot below used explicit disk arguments and the older payload format.

Use `commands/absd-sh` from the same platform build as the served sshd. If that build is elsewhere, pass `--operator-shell PATH` to its stripped `commands/absd-sh`. The builder reads the selected release from the operator image and requires both `/bin/absd-sh` and `/bin/sh` to match those bytes. Interactive sessions pass `-l`, which an older shell can reject just after authentication. On refusal, rebuild the operator image with the matching platform tools.

The same image discovers controllers and network families at boot. The GRUB entries specify no PCI addresses, NIC models or CPU count. Without a DMA remapper the serial status records reduced isolation. A shared bridge requester also reduces isolation. To require isolation for the installer, restart and select **Require device memory protection** during the 60-second boot menu. The installer runs on the bootstrap processor. Fresh installations offer separate normal, single-processor and safe-mode entries. **ABSD** requests automatic CPU selection on each boot. **ABSD with one processor** starts only the bootstrap processor. Device access and the polled console stay on the bootstrap processor. With no remapper, one eligible Ethernet controller may also receive direct memory access. The kernel reports that loss of protection. If no controller qualifies, use the local console.

**Install ABSD** is the default guided entry. Choose a disk by number. Check the model, size and serial, or the reported controller and port or namespace if the serial is blank. Type yes to erase. The installer rechecks the identity and the CRC token over the head, tail and payload. It erases only the first 4,720,640 sectors and the final 33 sectors. Keep backups. After an interruption, restart the installer and confirm a fresh install on the same disk only if you are sure you want to erase it. There is no automatic retry. Physical builds still verify the public key and exclude private material and rehearsal login data.

## Local setup media

For a fresh operator state with the three exact placeholders in
`native_installer.SETUP_FILES`, use `--local-setup` in place of
`--authorized-keys`. It carries no remote login grant. Do not distribute
an existing site image. The builder verifies the filesystem contents
and their manifest digests. Use a kernel with attended setup support.

Choose a disk by number, even when only one disk is listed. Check its model,
size and serial number. If the serial is missing, check the connection too.
Enter a new password for the operator account twice. Use 15 to 128 printable
ASCII characters, including at least one non-space. The installer shows stars. A mismatch
starts password entry over. At either password prompt, press Esc or submit an empty line
to go back to disk choice. Ctrl-C and Ctrl-U clear the current entry. Use a private keyboard or a serial terminal
with local echo and input recording turned off.

Fresh local setup uses automatic IPv4 (DHCP) on first boot. Type `offline`
to keep networking off or `net dhcp` to restore automatic setup.
To set a static IPv4 address before
confirmation, type `net` followed by your IP address, a slash and the number
of network bits from your network settings. The number tells ABSD which
addresses are on your local network. For example, many home networks use
`/24`. To use a router, type `gateway` followed
by the router's IP address.
Each successful `net` command clears the gateway. Each edit requires a fresh
confirmation.
After login, type `network` to check the connection and see how to change it.
Use `config show net-access` to inspect the outbound grant. The fresh default
allows operator sessions to reach public names over HTTPS and unauthenticated
HTTP. See [config(8)](../man/config.8) for narrowing and revoking the grant.
Include the [HTTPS client and its built-in roots](NATIVE-HTTPS-FETCH.md)
when preparing the operator image.

Read the summary. All files and operating systems on the selected disk
will be lost or become unreachable. ABSD erases about 2.4 GB at the start
and a small area at the end, then installs ABSD. ABSD does not write to the space between
those areas. Reaching old files there requires recovery tools. Back up what you want to keep before confirming.
Wait for “Type yes to erase disk N and install ABSD.” Type `yes` to proceed,
`no` to cancel, or `install` to review again. Restart to choose another disk.
Type `written` or `alibi` to check whether this run wrote to disk.
If power failed during installation, restart the installer and list the disks.
It marks an unfinished ABSD installation when enough of its layout remains.
No layout found does not mean the disk is empty. Check the model, size,
serial and connection again, as disk numbers can change. If you are unsure
which disk to erase or need files from it, stop. Otherwise it is safe to
select the same disk and confirm a fresh installation. This erases the
previous installation and starts over. Other disks are left alone.

Type `devices` for the disk list. The installer reports missing USB input when necessary.
After a successful install, remove the installation USB stick or disc. To
start ABSD, hold the power button until the computer switches off, then
press it again. A USB keyboard no longer works in the installer at that
point. With a round-plug (PS/2) keyboard, or once you have typed on a
serial console, the installer also offers "You can also press Enter to
restart." Release every key, wait a moment, then press Enter. On a PS/2
keyboard Enter counts only after the installer has seen that key released,
so a held Enter does not restart at any repeat delay. If the installer did
not see the release of the Enter that confirmed the install, the first
press does nothing and a second press restarts. On a serial terminal Enter
counts after 150 ms without serial input, so terminal key repeat faster
than that does not restart. The offer appears only when the installer has
a calibrated clock.
If ABSD does not start after that restart, use the power button.
Sign in from the disk with your password. Remote sign-in is off on fresh
local setup and requires separate keys.
On the installed system, `shutdown` requests ACPI poweroff. If ABSD cannot
power off through ACPI, it halts after shutdown. Use `shutdown` when DMA
containment is active, because the ACPI power button path is disabled in
that mode.

For advanced token enrollment, type `token N` instead of the disk number.
Enter the SHA-256 verifier in order as `part1 HEX` through `part4 HEX`
with 16 lowercase hex digits each. Never enter the secret token here.
Check the four parts before confirming. Type `part1 HEX` to start over.

For unattended image preparation, use the token enrollment options in
[Local console](LOCAL-CONSOLE.md). Disk erasure still requires confirmation
on guided media.

## Historical exact-disk QEMU software pilot (#143)

The supported pilot is a blank, 512-byte-sector QEMU SATA disk, selected by
IDENTIFY serial **and model and exact sector count**, with one AHCI controller
and exactly one possibly occupied implemented AHCI port (DET != 0, regardless
of readiness or signature). The base is accepted kernel `82e470de` / platform
`2eb2240e`; the candidate adds the native block writer and a native filesystem boot fixture.
Physical installation remains dependent on independently accepted AMD-Vi/named-disk
AHCI containment from the hardware experiment (`52cae2a`). That branch is
read for context, not merged or required for this QEMU candidate.

Use [FreeBSD's install sequence](https://docs.freebsd.org/en/books/handbook/bsdinstall/)
(plan, explicit destructive commit, verify, installed boot) and
[OpenBSD's response-file approach](https://man.openbsd.org/autoinstall.8)
for deterministic supplied answers. No source is imported. A Linux installer
would defeat native writes; a new FAT writer would duplicate working media
machinery. Instead, the existing `install_disk.py` GPT/ESP recipe stages a
sparse immutable boot payload, embedded in a dedicated kernel by the existing
build owner. GRUB loads that kernel into reserved RAM; no USB driver or network
server is needed. `PLAN.json` carries disk identity, geometry, source revisions,
ESP file hashes and artifact SHA-256 identities.

The layout is unchanged: protective MBR and both GPT copies; 256 MiB FAT32 ESP
at LBA 2048; 2 GiB ABSD state at LBA 526336; the rest unallocated. The state size
uses the existing [measurement](storage-sizing-20261102/RESULTS.md). The ESP
contains `/EFI/BOOT/BOOTX64.EFI`, kernel and GRUB configuration. Firmware loads
the removable-path EFI loader on the installed disk without an NVRAM edit.
The installed kernel runs a fixture through the existing filesystem/storage
owners used by FSD. They format the bounded state region on its first writable
mount. The fixture creates and syncs `/native-installer-143`, then verifies
those bytes on its next boot. A normal FSD served boot additionally needs the
existing release importer to provision its selected release; that is deferred.
There is no SSH daemon, baked-in login key or network configuration in this pilot;
operator-supplied enrollment and a normal served boot remain #143/#123 work.

The shipped `installer.iso` boots **inspection only**. It prints the selected
IDENTIFY identity and proposed layout and reports `REFUSED consent`. Installation
requires an explicit `install-consent=CRC32` bound to the embedded exact-disk
payload plus `ahci-write=SERIAL`. The E2E runner creates that consent-bearing
boot configuration only for its disposable fixture. The native engine checks
the entire disk is zero before writing anything; unsupported, ambiguous,
nonempty, mismatched or damaged inputs refuse. No overwrite of preexisting data
is implemented. Payload records may touch only boot metadata/ESP and backup GPT.
It writes, flushes and verifies ESP and backup GPT before the primary GPT,
writes the protective MBR at LBA 0 last, then flushes and reads those back.
`INSTALLED` means both flush/readback passes
completed; `REFUSED` means no installation write was attempted; `INCOMPLETE`
means a write or later barrier/readback failed.
This blank-only pilot refuses a nonempty target, including a partial
installation. Use a new disposable blank target for another pilot run.
The guided installer described above supports a fresh installation on the
same disk after confirmation. Neither mode resumes or rolls back writes.

CRC32 detects accidental media damage, not hostile replacement; trusted media
is an assumption and Secure Boot is deferred. Identity and consent last only
for this boot. There is no authority transfer, live replacement or schema
conversion; the private sparse format is `ABSDINS1`, bounded to 64 MiB. Existing
block timeout retirement remains in charge. Practical negative tests cover this
single-writer straight-line flow; a concurrency model adds no present coverage.
The reviewer/steward owns acceptance of the exact candidate and boot evidence.

Build the platform core with `ABSD_SSH_STAGE="$PWD/.staged-ssh"`, build an installed
kernel with `ABSD_EXTERNAL_USER_ELF=.../install_persist` and no
`ABSD_FILE_SERVER_ELF`, then run `scripts/native_installer.py --help`.
The builder refuses dirty platform or kernel source trees, including untracked
files, before creating output. Commit source changes before building artifacts.
Run `python3 -B -I scripts/test_native_installer.py` for host tests. Prepare the
OVMF sequence with `scripts/native-installer-e2e.py --artifact DIR --expected-plan-sha256 ACCEPTED_SHA256 --work NEW`;
the digest must be supplied independently from the reviewed artifact. It creates
`COMMANDS.json` and executes no VM. Execution retains `RECEIPT.json` with each
observed exit, unfinished cases, and host GPT, boot payload, ESP and persisted
file verdicts, including failures and timeouts. Only after independent apparatus
review and host admission, private development builds can add `--execute`.
This source snapshot only supports offline preparation. Execution requires
an admitted KVM host. Nested KVM is unsuitable for the filesystem
worker's 120,000-tick deadline. The sequence uses one 1-vCPU guest at a time,
with 512 MiB by default. The shared RAM policy permits `ABSD_GUEST_RAM` to
raise that request, rejects malformed or below-floor values, and records the
selected size in `COMMANDS.json`; host admission must cover that size. It runs eight boots,
300 seconds per boot, fresh OVMF variables each time, and no raw devices. It
independently checks GPT, ESP files, refusal byte identity, the persisted file
through the existing host filesystem reader, and both cold boots
with the installer ISO removed. CD media has explicit `bootindex=0`; the
installed disk has `bootindex=1`. The install case also requires exactly two
native FLUSH CACHE EXT commands in the QEMU ATA trace after `INSTALL PLAN`,
independent of guest reports or PASS.json. This observes command submission,
not power-loss durability. `APPARATUS.json` records the actual QEMU version on
execution; offline preparation marks it unobserved and invokes no QEMU.
Linux parent-death SIGKILL ties QEMU's lifetime to the runner, including abrupt
runner death. Keep at least 60 GiB free plus an 8 GiB forecast.

Physical use still requires re-IDENTIFY immediately before the first write;
the full blank scan leaves a hot-swap interval. Consent media is currently
created only by the disposable E2E fixture, not an operator installation flow.
Wrong model/size have host negative coverage only, and the unallocated tail
between state and backup GPT has no separate runtime zero check. Positive
host filesystem inspection is first exercised by boot 7 (`cold-first`). These
limits do not grant physical admission or a normal served-boot claim.

## Historical served rehearsal

Only the rehearsal uses ABSDINS1 and explicit target parameters. This is separate from the physical guided boot.

`native-installer-e2e.py` runs `scripts/native_installer_e2e_overwrite.py` for a
rehearsal-variant served artifact (`--operator-key` is the private half of the image's
key): the containment word set with the production kernel, then inspect with the token recomputed on the host; the shipped
commit entry unedited (`token-word`); a wrong token and a stale one (disk changed after inspect);
the overwrite of a disk holding a previous two-partition layout, checked by GPT,
payload, ESP files, state partition against the operator image, both install regions
exactly zeros plus payload records, erase progress, an unchanged
unallocated span and three FLUSH CACHE EXT; then two cold boots of the installed disk
that reach sshd, write files over SFTP, `sync`, `shutdown`, and read them back with the
same host key, the host reader agreeing and the storage fence clean after each.
QEMU 8.2.2's AMD-Vi model has no IVRS EFRSup, so install and served boots are
uncontained on QEMU's emulated disk model; this rehearsal does not qualify physical hardware.

## Recovering after an interrupted boot

If ABSD verifies the installed disk and offers `recovery>` after a power
cut, type `recover` and press Enter within 60 seconds to resume from the
last committed files. Unsynced changes may be lost.

Type `stop` or wait to leave the disk unchanged. At `diagnostics>`, type
`log` for kernel messages and `more` for another page. Type `retry` to bring
back the offer, then type `recover` at the new prompt. Type `shutdown` to
switch off. The disk still
needs recovery when you restart. This prompt has no sign-in or file access.

## Inspecting a disk after an interrupted boot

After an unexpected stop, ABSD may be unable to tell whether earlier
writes can still reach the disk. It then blocks new writes. **Do not
reinstall or format the disk.** This version has no on-device repair for
that condition. An orderly shutdown from inspection turns off the computer
without changing the previous boot's disk records. Starting it again may
return you to inspection.

When services have stopped, you may see a read-only login. Enter your
operator password or token at the hidden prompt. After the first and
second failed attempts, wait 2 and 4 seconds respectively for the next
prompt. The prompts have no time limit. Three failed attempts return you
to kernel diagnostics. Use `status` to review what happened, `ls` to list
your home directory and `cat NAME` to preview up to 512 bytes of a file
directly in that directory. Input is hidden. The preview escapes control
characters. A preview is not a backup.

Type `shutdown` to ask the computer to switch off. The screen warns that
the disk still needs recovery. If power-off fails, follow the power button
instructions. Typing `exit` twice ends inspection and leaves the computer
on. Hold the power button until it switches off.

If the filesystem or its recovery records cannot be verified, ABSD
withholds the file preview. Press Ctrl-] then k for kernel diagnostics
when offered. Record the message. Keep the disk offline and ask for help
making a copy before attempting repair. Preserve the original and any
existing backup separately. The [operator image procedure](OPERATOR-RUNBOOK.md#9a-recover-a-writable-machine-after-an-unclean-stop-operator-act)
is only for its specified host-managed image. Never apply it to an installed
disk or edit the recovery records by hand.

### Private profile recovery on guided installs

Prepare while the system still works. Enroll a distinct recovery password with
`passwd recovery` at the active local console. Repeat to rotate. Use
`passwd revoke-recovery` with the current operator login to revoke. Keep the
recovery password off the machine. Losing it leaves ordinary login and safe
mode available. Neither physical presence nor a rescue ISO grants access.
See `man local-console` for the repair and its limits.

For a stopped, standalone raw VM installation on a trusted Linux host, keep
the verified plan, manifest and original installed GRUB configuration hash
with the installation record. The image builder can export a private
recovery kit from the platform repository at image preparation time.

```sh
sh scripts/package-rescue.sh "$PLATFORM_COMMIT" tools.tar
```

Keep the printed SHA-256 with the trusted installation record. The archive
contains the tool sources and profile, without the installation data or
credentials. On a trusted Linux host with Python 3.11 or newer, GRUB tools
and matching EFI modules, mtools, xorriso and faketime, start in a new
private directory containing the archive. Verify the separately retained
digest before extraction. No developer checkout or compiler is needed.

```sh
printf '%s  tools.tar\n' "$TOOLS_SHA" | sha256sum -c - &&
  tar xf tools.tar &&
  (cd absd-rescue/scripts && python3 -EB -m unittest test_profile_rescue test_rehearse_update)
```

Stop on any failure. From inside the extracted `absd-rescue` directory
(or the matching platform checkout), use absolute paths to the disk,
plan, manifest and a new output file in place of the example names.

```sh
python3 -B scripts/profile_rescue.py disk.raw media/PLAN.json neutral/MANIFEST rescue.iso \
    --plan-sha "$PLAN_SHA" --boot-sha "$BOOT_SHA"
```

Use the digest of the actual installed menu after disk binding, before slot
rotation. The plan and manifest must match the active release and installed
menu template. This first route covers the default port policy. Prepare
again after an upgrade. Preserve the ISO and its validated digest separately.
Keep the ISO private. The ISO contains the matching boot kernel with embedded
maintenance tools and disk binding. It carries no recovery password.

With ordinary service stopped cleanly, boot the ISO and check the read-only
inspection. Press Enter to cancel or explicitly request the scoped repair.
The installed boot files need not be usable. The filesystem, recovery ledger,
selected release record and enrolled authority must still be intact.
A mismatched installation, unproven storage reset or unresolved write
obligation requires separate investigation. Do not reinstall to clear one.

For the x86-64 Linux compatibility supervisor with a low-address
executable, choose **ABSD with one processor** at the installed boot menu.
The kernel refuses these supervised images while user SMP is active.
A normal restart restores automatic CPU selection. Native applications
and DOSBox do not require this selection.

For a distribution audit of the attended image, pass `--attended-setup`
to `scripts/native-c-image-audit.py` with the stock plan and source
attachments. This selects the four exact neutral installer placeholders,
the network policy in `docs/PRIVATE-LAN.conf` and disabled time queries.
That policy permits HTTP and HTTPS to local and remote addresses. Use the
ordinary blank profile for the kit without attended setup. Both profiles
require the installed Awk notice.
