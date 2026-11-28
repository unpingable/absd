# First-boot key enrollment

The developer preview ships its operator disk with an empty
`/ssh/authorized_keys`, so every copy belongs to nobody until its user adds a
key. An unenrolled disk does not serve. sshd refuses an empty key file
("no keys", `ssh/keys/src/lib.rs`) before it listens, and `absd-try boot` refuses
such a disk before booting it. There is no shipped key and no fallback.

After enrollment, use `shutdown` in the running operator session to stop
the guest. The foreground `absd-try boot` reports
`POWERED OFF cleanly (ACPI S5)` when the current boot logs the S5 transition
and QEMU exits successfully. Older images that use the debug-exit halt report
`HALTED cleanly`. QEMU exit status zero without current-boot S5 evidence
is a boot failure.

If the helper reports `qemu_unavailable`, install `qemu-system-x86` on
Ubuntu or point `ABSD_TRY_QEMU` at an executable QEMU binary. This check
runs before `create` writes a machine or `boot` replaces its previous logs.
The `verify` command can check downloaded assets without QEMU installed.

When creating a machine, the helper checks the size and SHA-256 of the
expanded disk. It leaves zero-filled regions sparse where the host
filesystem supports holes. The guest still sees the image's declared disk
size.

Quote host paths in the shell when they contain spaces. The preview helper
supports commas in the machine directory and in the enrollment socket's
temporary directory. If the enrollment socket's encoded pathname would
exceed Linux's 107-byte limit, the helper uses a private temporary
directory under `/tmp` for that socket. The machine and its logs stay
in the chosen machine directory.

When the guest's SSH server is listening, `absd-try boot` prints `READY`
followed by the login command of the [quickstart](preview/QUICKSTART.md):
no user SSH configuration or agent, no system known-hosts file, one
identity, and strict checking against the machine's `known_hosts`. Both
paths in the command are absolute, with their directories resolved
through any symbolic links, so they name the files `boot` itself uses.
Enrollment records the path of `KEY.pub` without its suffix, resolved
the same way, in the machine's `login-key` file, and the command names
that path when a regular file is there. The helper never opens the key.
It does not follow a symbolic link at the final name of the record or
of the key: a linked record is replaced or ignored, and a linked key is
not offered. Links in the directories above them are resolved, not
refused. Otherwise the command shows `KEY` for you to replace. OpenSSH
expands `%` tokens and `${VAR}` in these paths, so a resolved path
containing `%`, `${`, a quote, a backslash or a control character is
unsupported. `create`, `enroll` and `boot` refuse a machine whose
resolved path is unsupported (`ssh_path_unsupported`). `create` and
`enroll` also refuse when the identity path derived from a single-key
`KEY.pub` is unsupported. `boot` does not refuse for an unsupported
stored identity: its command shows `KEY`.

**Trust boundary.** Enrollment takes the user's public key over the
virtual machine's serial line. That line is trusted only inside the user's
own local QEMU, or a bootstrap environment that only the user controls.
It is not a remote or unattended enrollment service. Anyone who can write to
that serial line during an enrollment boot chooses the machine's operator
key.

## The enrollment image

Owner ruling 2026-10-16 (absd-coord #31, slice A) makes the enrollment image
a separate image, chosen when it is built. No boot option enables
enrollment, and no ABI provides it.

- The kernel is built with `make ENROLL_STREAM=1 durable-iso DURABLE_STEP=1
  EXTERNAL_USER_ELF=absd-enroll.elf`. Its init runs one durable worker
  generation with the absd-stream-v1 serial input (kernel
  `docs/USERSPACE.md`). The image refuses to start if it also carries
  embedded input, a broker, a reader or a file server, or if it was granted
  a NIC.
- The worker is `absd-enroll.elf` (`ssh/enroll/src/main.rs`, built by
  `scripts/build-ssh.sh`). It reads the whole stream and judges it before it
  mounts anything:
  - The stream must hold exactly one importer record (`ABSDFIX1`) for
    `/ssh/authorized_keys`, at most 16 KiB, matching its SHA-256.
  - The bytes must be printable ASCII, tab and line ends only, with CR
    allowed only before LF.
  - Every key line must pass sshd's own `parse_authorized`, with at least
    one key and no key twice.

  Anything else is refused by name: `ENROLL REFUSED reason=malformed`,
  `duplicate`, `empty`, `extra-file`, `path`, `digest`, `truncated`,
  `too-large` and so on. The worker then exits 95 and the disk is not
  touched.
- An accepted key is written in one commit. The worker mounts the filesystem
  already on the disk, and never formats: a blank device is refused. It
  requires the writable placeholder the blank disk carries, replaces its
  bytes and syncs once. The filesystem commits nothing before that sync,
  so the commit protocol leaves the old file (empty on a first enrollment, the
  previous key set on a re-enrollment) or the new one. The
  enrollment matrix shows this only for an abrupt QEMU stop (model M1,
  docs/POWER-LOSS.md), not under the device law. The worker reads the file
  back and prints
  `ENROLL OK keys=<n> sha256=<hex>`.
- The helper (`scripts/absd_try.py enroll`) then reads the whole disk with
  the host reader. It requires exactly one new commit, the key file equal to
  what it sent, and every other object identical.

The helper validates the key with the same rules before sending it
(`key_lines`). The case files in `ssh/enroll-cases/` hold the helper and the
worker to the same verdicts: each file's name carries its expected verdict,
and both test suites read the directory.

An enrollment that does not finish is an explicit refusal, never SSH with
an empty key set. When the stream is refused or the enrollment boot stops
part-way, there are three outcomes (a storage or read-back error the worker
reports is a refusal of its own, with the disk as the error left it):

- The stream was refused, and the disk is unchanged.
- A stop left the old file. On a first enrollment that is the empty
  placeholder: the next boot is refused for want of a key, and the user
  enrolls again. On a re-enrollment, the previous keys still work.
- The key was committed, but the stop came before the helper saw
  `ENROLL OK`, so the acknowledgement was lost. The helper reports a failed
  enrollment while the disk holds the new key. Enrolling again replaces it
  with the same or another key in one more commit.

`scripts/enroll-matrix.py` boots the enrollment image under QEMU through
every case.

## Managed configuration generations

After authenticated configuration administration creates a selector, legacy
enrollment refuses before writable admission. Its physical authorized_keys
replacement would not change the selected profile. Use authenticated explicit
`config apply` for selected authorized keys, or the generation-aware halted
`release.py reconfigure` path; see [config(8)](../man/config.8). Timed key trials
are unsupported and Apply has no automatic rollback. Keep a working
authenticated session and local recovery available until a new session verifies
the selected keys. Malformed and bootstrap
selectors also refuse enrollment; they do not grant a fallback write path.

Managed state durably requires the protocol-3 configuration reader through the
versioned selection marker described in [RELEASE.md](RELEASE.md#managed-configuration-reader-requirement).
Older selection readers refuse before authentication. Current release
select/rollback preserve the fence and refuse incompatible targets; managed
migration and replacement restore refuse rather than restoring old authority.
Configuration timeout, reboot recovery, and UNKNOWN confirmation handling do
not select an older software release.
