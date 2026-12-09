# Native installer software pilot (#143)

The supported pilot is a blank, 512-byte-sector QEMU SATA disk, selected by
IDENTIFY serial **and model and exact sector count**, with one AHCI controller
and exactly one possibly occupied implemented AHCI port (DET != 0, regardless
of readiness or signature). The base is accepted kernel `82e470de` / platform
`2eb2240e`; the candidate adds the native block writer and a native filesystem boot fixture.
Physical Igner remains dependent on independently accepted AMD-Vi/named-disk
AHCI containment from `lane/igner-served-20261104` (`52cae2a`). That branch is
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
means a write or later barrier/readback failed. Interrupted disks remain
nonempty and refuse automatic retry: retain the disk and media for offline
inspection, then prepare a new disposable blank target. There is no resume or
rollback promise after an external write.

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
review and host admission, add `--execute` with a fresh work directory. It
refuses crow and requires QEMU 8.2.2. Use bare-metal KVM on bob through
`vm-admit --profile absd-noble`; nested KVM is unsuitable for the filesystem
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

## Served installs for Igner (Igner install plan S1-S5)

`native_installer.py --operator-image IMG --boot-line physical|rehearsal --model MODEL`
builds a served artifact. The payload (`ABSDINS1`, now the Multiboot2 module
`absd-install-payload` rather than bytes embedded in the kernel) also describes
the 2 GiB state partition, filled with a 2g-profile operator image (its
`network.conf` and `authorized_keys`, from `build-operator-image.sh --disk-profile 2g`;
the address is a build input of that image). The installed disk is the ESP with
GRUB and the served kernel, plus that image as partition 2. The installed
`GRUB.CFG` line is `durable=0 net fsd served ... block-partition=GUID ahci-write=SERIAL`;
the physical variant adds `dma-contain=ahci@05:00.1,rtl8125@NIC net-rtl8125`, the
rehearsal variant omits them, and both keep `halt-on-exit`. The installer kernel is
the served kernel itself.

The installer media menu is on the graphics console. `INSPECT ONLY` is the default
(30 s timeout; it writes nothing) and prints `INSTALL PLAN`, `INSTALL LAYOUT`,
`INSTALL TOKEN t` and `INSTALL REFUSED consent`. The `INSTALL` entry carries
`install-overwrite=TYPETOKEN`, which the kernel refuses as malformed: the owner
presses `e` and types the token. Both entries carry `install-payload=CRC`, the
payload CRC32 written by the builder; the kernel refuses `payload-crc` before the
token if the module differs (a stick that reads back wrong the same way each time).
The commit holds one AHCI link session from before its re-IDENTIFY to its last
write (any connect/PhyRdy change, DET change or port recovery ends it and every
later command is refused) and prints `INSTALL ERASE n/2305 MiB` every 256 MiB.
A physical build requires `--model` and `--authorized-keys` (the image must hold
exactly that key, never the rehearsal key or the rehearsal image's local-login
verifier), and any served build refuses an image MANIFEST listing private material
(seeds, tokens, private keys). The policy is `consent-bound-overwrite`: the token
is CRC32 over the identity, LBA 0..2048, the last 33 sectors and the payload CRC
(`native_installer.token` mirrors the kernel; a shared golden value pins both). The
commit boot re-IDENTIFYs, recomputes the token, zeroes LBA 0..4,720,639 and the last
33 sectors, flushes, then writes as before. LBA 4,720,640..N-34 is never read or
written. Physical admission is `docs/hardware/IGNER-CONTAINMENT.md` (kernel), "Native install".

`native-installer-e2e.py` runs `scripts/native_installer_igner.py` for a
rehearsal-variant served artifact (`--operator-key` is the private half of the image's
key): the containment word set with the production kernel (including a wrong and a
missing `install-payload=`); inspect with the token recomputed on the host; the shipped
commit entry unedited (`token-word`); a wrong token and a stale one (disk changed after inspect);
the overwrite of a disk holding the old 2026-11-05 Igner layout, checked by GPT,
payload, ESP files, state partition against the operator image, both install regions
exactly zeros plus payload records, erase progress, an unchanged
unallocated span and three FLUSH CACHE EXT; then two cold boots of the installed disk
that reach sshd, write files over SFTP, `sync`, `shutdown`, and read them back with the
same host key, the host reader agreeing and the storage fence clean after each.
QEMU 8.2.2's AMD-Vi model has no IVRS EFRSup, so install and served boots are
uncontained on QEMU's emulated disk model; the real model and containment are proved
only on Igner.
