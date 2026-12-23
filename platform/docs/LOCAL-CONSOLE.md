# Managed local console

The operator image built with kernel `ABSD_LOCAL_CONSOLE=1` serves local login
through the same shell, line discipline, process control and filesystem bindings
as SSH. It needs neither a NIC nor MWM. Init alone reads physical Console input;
children receive private pipes and never a physical keyboard capability. The
physical display and keyboard path still requires an observed hardware run.

## Recalling commands

At the primary shell prompt press Ctrl-P for the previous command and
Ctrl-N to move forward. Moving past the newest entry restores the draft.
Ctrl-A and Ctrl-E jump to the beginning and end. Ctrl-B and Ctrl-F
move one character. Ctrl-K cuts to the end. Type a prefix and press
Ctrl-R to find an earlier match. Ctrl-G cancels the search.
Edit the recalled line before pressing Enter. History stays in that
session and excludes login and application input.

## First sign-in after guided installation

The console identifies the local account as `Signing in as operator`.
After logout or an unsuccessful sign-in, wait for the prompt to return.
Keys typed during the delay are discarded.
At `Password:`, enter the password you chose on
[`--local-setup` media](NATIVE-INSTALLER.md#local-setup-media). The local
prompt stays usable while waiting for a DHCP lease. Remote sign-in (SSH)
is off on fresh local setup. The `sshd: port 22…` startup line reports
configuration and can appear while remote sign-in is off.

### Enabling SSH after local installation

A DHCP lease establishes network configuration. SSH has a separate
service state. Sign in locally and run `help ssh`. On a fresh private
installation, [offer the first public key from a LAN workstation](SSH-KEY-OFFER.md).
If you already have the public key file on ABSD, run `ssh-enroll file PATH`.
Check the complete fingerprint on your trusted client. Confirm only a match
with `ssh-enroll confirm CODE`, otherwise use `ssh-enroll cancel`.
Check `svc status sshd` and `net-status` and compare the host fingerprint
before connecting. Enrollment requests startup automatically.

The manual configuration route below is for older images or replacing a
list. Run `config show` and record the current revision. Applying authorized
keys **replaces the entire operator key list**. If you already have keys to
keep, use the [replacement procedure](#replacing-an-operator-key) below.

For manual enrollment, have the client’s Ed25519 **public** key file
(`.pub`) in front of you. Leave the private key on the client. At the ABSD
console, choose an unused file name. The example uses
`/home/operator/offer` and will overwrite it if it exists. Replace
`PUBLIC_KEY_DATA` with the complete second field of the public key line.
Omit any trailing comment.

```text
echo ssh-ed25519 PUBLIC_KEY_DATA > /home/operator/offer
cat /home/operator/offer
```

Compare both fields with the original, including capitalization. Stop if
they differ. Run the check first. If it succeeds, apply using the revision
you observed in place of `2`.

```text
config check authorized-keys /home/operator/offer
config apply 2 authorized-keys /home/operator/offer
config show
svc status sshd
```

Check that the intended configuration became active. If you created the
temporary file above, remove it with `rm /home/operator/offer` after
successful enrollment. If sshd is offline, inspect `svc history sshd` and check the
remaining attempts. Start it locally with the generation shown by status.
For example, for `state=offline generation=1`, run

```text
svc start sshd@1
svc status sshd
net-status
```

Wait for `listener: listening` in `net-status`. To see the host fingerprint
again at the local console, run

```text
grep SHA256 /var/log/sshd
```

Look for a complete `sshd: host key 256 SHA256:… (ED25519)` line.
This log can include earlier boots. Identical repeats are normal. If the
line is missing, fingerprints disagree or you cannot establish which key
is current, stop and verify the current startup record locally.

On first connection compare the **server host key** fingerprint displayed
by the SSH client with that full local SHA256 value. Stop if they differ.
The operator key you enrolled identifies the user. Confirm access from
the client. See [svc(8)](../man/svc.8)
for limits and recovery. An image built without SSH has no transport to start.

### SSH is running but the client cannot connect

Run `netstat -i` locally. Compare the selected MAC address with the
port connected to the client's network or, in a VM, the adapter with
the SSH forwarding rule. A DHCP lease and a listening socket in
`net-status` can both be valid on a different network.

See `man afterboot` for automatic port selection. After changing the
cabling or VM connections, restart if you need to select another port.
Check the MAC again and reconnect from the client with the same verified
host key. On a stopped standalone VM disk you can also
[configure a wired port preference](INSTALLED-UPGRADE.md#optional-wired-port-preference).

### Replacing an operator key

Keep a working local login available. The authorized keys file replaces the
entire list. Include every public key that should retain access. Keep private
keys on the client. Use the check and apply sequence above with the current
revision. An authorized operator can also perform this change over SSH.
Immediate apply has no automatic rollback.

Start a fresh connection with the new key and the previously verified host
identity. Check that the retired key no longer admits a fresh connection.
Existing authenticated sessions retain their rights. Replacing a key does
not end those sessions or their jobs. See [config(8)](../man/config.8).

After a system upgrade or rollback, check the host identity and repeat the
fresh login checks before relying on remote access. If the host identity
changes unexpectedly, stop and investigate locally.

## Enrollment and rights

To prepare an image for attended password setup, run the operator builder
directly. Replace `KERNEL`, `KEYS` and `OUT` with the kernel checkout,
authorized public keys file and output directory.

```sh
python3 scripts/operator_image.py build --kernel KERNEL --authorized-keys KEYS \
    --local-first-boot OUT
```

The installer carries the enrollment record from its input image onto the
target disk. The build wrapper uses token enrollment by default.
Keep physical custody until enrollment completes.
At the first local prompt enter the same password twice, then sign in.
For this first-boot enrollment prompt, use 15 to 128 printable ASCII
characters with at least one non-space.
Input is hidden. The console stores a salted PBKDF2-HMAC-SHA256 verifier
(600,000 rounds, 16 random salt bytes) at `/ssh/local-login`, syncs it and
checks the readback. Subsequent logins use `Password:`. Press Ctrl-] then ?
for console options.
If enrollment cannot be verified or power fails during setup, restart and
complete local disk recovery if prompted.
Sign in with the chosen password if prompted, or enter a new one twice if
the setup prompt returns. Keep custody of the machine throughout. No host
token or reinstall is required. SSH enrollment is independent.

## Everyday commands

After signing in, type `help` and press Enter to see these commands.

| Command | What it does |
| --- | --- |
| `passwd` | Change your local sign-in password. |
| `network` | Check your network connection. |
| `net-status` | Inspect the selected link, address and listener. |
| `man afterboot` | Read the guide to this installation. |
| `man software` | Find commands, build programs and install local packages. |
| `ls` | List files in this folder. |
| `cat notes.txt` | Read a file. Use your file's name in place of `notes.txt`. |
| `exit` | Sign out. |
| `shutdown` | Turn off this computer. |
| `reboot` | Restart this computer. |
| `help shell` | Get more help with commands and scripts. |

File changes save automatically. Run `sync -v` to make sure your changes are
on disk. It prints the commit number and then “Saved to disk.”

Check for [cc(1)](../man/cc.1) with `which cc`. If present, from your home
directory, with a file named `hello.c`, run
`cc hello.c -o hello && ./hello`.

For the full shell manual, type `man absd-sh`.

Use `clear` at the shell or press Ctrl-L to redraw an unfinished command.
`more` and `man` use the console dimensions when available. To choose a
page length yourself, use e.g. `more -n 30 FILE`.

## Changing the local password

Every sign-in prints "To change your password, type passwd. For commands,
type help." At the active local shell, run `passwd` without arguments. Wait
for each hidden prompt. Enter the current password, the new password and the new
password again. The enrollment rules above apply. Ctrl-C cancels. A wrong
current password uses the login retry delay. After `Password changed.`,
sign out with `exit`, wait one second and sign in with the new password.
Other signed-in sessions stay open. This command is unavailable over SSH
and on token images.

Only the console owner reads these answers. The shell sends an empty
request and waits for a result. The owner makes one change at a time
across both terminals, checks the current verifier, derives a fresh salted
verifier and asks FSD on its private control channel to compare the saved
record and replace it. The operation grants no new mount. FSD syncs a
private sibling before replacing the name. The owner checks the reply and
the saved bytes before reporting success. This works for enrolled passwords
including legacy base64 records.

If the file server refuses the change and the current password is still
verified, keep using that password. If storage cannot be verified, local
sign-in stops. Restart, complete the usual disk recovery and try the new
password, then the old one if needed.
An interruption can leave either complete record under the flush assumptions
below. It does not return the account to first-time setup.

## Enrollment storage

While enrollment is pending, the file server lists a ninth mount on the
private sshd control channel. It permits writes to `/ssh/local-login` alone
under the read-only `/ssh` tree. Session binding requests remain limited
to eight mounts. Use the matching runtime and file server together. Older
clients that limit control listings to eight stop before the setup prompt
with `sshd: control mounts: -5`.

The provisioned 87-byte file preserves its first 14 bytes
(`ABSD-LOCAL-2 p`) and final LF. The middle holds the salt, 32-byte result,
and the first 24 bytes of SHA-256 over both. An interrupted overwrite,
including a mixture of attempts, retains this envelope. Only a failed
checksum inside that envelope permits setup on the private console channel.
An absent file, wrong envelope or legacy verifier grants no such right.
Legacy tokens and already saved base64 password records remain readable.
This check addresses accidental tears. Anyone able to replace the disk
contents is outside the physical custody assumption.

ABSD is single-threaded. A local attempt advances by at most 1,024 HMAC
iterations per server pass. The loop continues to service network and
liveness work between slices. Typeahead during derivation is discarded.

At orderly shutdown the finalizer syncs data and metadata first. It then
writes the clean sector and checks completion of FLUSH CACHE. Durability
depends on that ordering and both successful flushes. Reading the sector
again with the filesystem cache disabled verifies the returned bytes.
A mismatch prevents a successful shutdown report. A successful read
cannot replace either flush or detect a drive that lies about persistence.

For a legacy token image use the existing build-host command.
On [guided local setup media](NATIVE-INSTALLER.md#local-setup-media), set
your password during installation. Use 15 to 128 printable ASCII characters.
Spaces count. At `Operator password:` enter the same password and press
Enter. Input stays hidden. The same password also opens read-only inspection
after an interrupted boot. Use a private terminal with local echo disabled.

The 87-byte file `/ssh/local-login` starts with `ABSD-LOCAL-2 operator `
(including the final space), followed by standard Base64 of a 16-byte salt
and 32-byte PBKDF2-HMAC-SHA256 result, then LF. Version 2 fixes the cost at
600,000 iterations. Protect disk images and backups. Anyone who can read
this file can test guesses offline. Older systems that only understand
version 1 cannot log in with a version 2 file.

### Advanced token enrollment

For unattended builds the version 1 descriptor remains available.
Run this on the build host.

```
python3 scripts/local-console-enroll.py --verifier local-login --token-file operator-token
```

Both files are created exclusively with mode 0600. Install **only** `local-login`
at `/ssh/local-login` (an image built with `--no-ssh`: `/accounts/local-login`)
through the image's existing filesystem-import/defaults
path. Keep `operator-token` outside the image under operator custody. It contains
a fresh random 128-bit token encoded as 32 lowercase hexadecimal characters.
The installed descriptor contains its SHA-256 verifier, not the token. This is
a random-token login, not a human-password storage scheme. No built-in identity
secret exists. Missing or malformed legacy enrollment disables local shell access;
SSH public-key enrollment is separate and retains its existing policy. Rotate
local access by replacing the verifier in a halted image and retiring its old
token; live token rotation and account management are not implemented.
The separate authenticated `config` builtin supports timed network/SSH-port
trials and immediate Apply of network, SSH service settings, public SSH
authorized keys and hostname; see [config(8)](../man/config.8). Keys, hostname
and non-port SSH policy are Apply-only, with no timed rollback. It does not
rotate this local-console token.

The local identity is `operator`, with the same explicit rights as an SSH
operator session: `/home/operator` and its own `/tmp/session-N` writable;
`/bin`, `/etc`, `/share` and `/var/log` readable. `/ssh`, including the verifier
and SSH key material, is excluded. Its existing session-control channel admits
`passwd`, `network`, `ps`, `clock`, `config`, `shutdown` and `reboot`; no machine capability is handed
to a shell. Configuration confirmation records an explicit enrolled-local basis.
With no NIC or malformed startup inputs, explicit Apply records
`explicit-local-next-boot`: no live networking or timed rollback is claimed,
and no Confirm is needed. Reboot after observing the durable Apply; in
`--local-only` QEMU, halt and relaunch normally to restore the emulated NIC.
A local transport Try remains provisional and requires separate confirmation.

Run `network` or enter `status` alone to see the link and the installed IPv4
address. While networking is active, the link is up, and an IPv4 address and
an on-link default router are available, the NIC checks for an ARP reply in
the background. Each check broadcasts up to three ARP requests on the local
link for the router's IPv4 address, at least one second apart, using the
machine's current IPv4 and Ethernet addresses as the sender. After a reply
or a completed check with no reply, the next check waits 30 seconds. An
interrupted check can retry after one second.

ARP replies are unauthenticated. `Router answered: yes` means some host on the
local link recently answered for that address. `Router answered: no` means
three requests were submitted and the reply window closed without a reply or
a known receive failure. `Router answered: not confirmed` covers a check in
progress and missing or inconclusive evidence.

While automatic IPv4 is still obtaining its first lease, which includes
the conflict check before the address is installed and usually takes
under fifteen seconds after boot, `network` says `Getting an address from the
network.` and `Router answered: not yet checked.` The first sixty seconds of
acquiring are reported this way. When the network offered an address that
this system will not use, `network` says `The network offered an address this
system cannot use yet (` followed by the reason: its router is outside the
offered network, its router has the same address as the one offered, the
offered network has no room for a separate router, or the offer failed a
safety check. After that, or after a conflicting or expired lease, or with no
automatic addressing, it says `No IPv4 address.`

The console adds a sentence when a committed change needs a restart or a
saved trial still needs confirmation. Use `config show network` to inspect
those settings. Scripts still get a numeric `status`.

## Operating the console

Boot first prints the existing startup evidence. Init enables the login view
only after the worker's complete ready marker and a subsequent drain of FSD
startup records. Input before the prompt is discarded; Ctrl-] k still opens
read-only kernel maintenance while startup is held. Local readiness, including
an unenrolled view, does not establish an SSH listener or host network readiness.
After handoff, ordinary service output remains in `logs`; the raw serial worker
capture contains only the original startup prefix and has no complete-stream
END record. It is not a full service transcript. A boot without the local
console retains complete serial framing.

At `operator token:`, type the enrolled token and Enter. Spaces between token
groups are ignored. Input stays hidden.
Failed authentication delays all local login views together by 2, 4, 8, 16,
then 30 seconds. Input during the delay is discarded. Resource/storage refusal
uses the same bounded delay per view and requires another explicit login.
There is no automatic shell respawn.

Press and release Ctrl-], then the indicated ordinary key:

| Key | Action |
| --- | --- |
| `1`, `2` | Select either retained text session; each requires its own login |
| `l` | End the selected session and clear its transcript and input |
| `k` | Select read-only kernel maintenance; repeat for a new snapshot |
| `r` | Return to the selected login/session and replay its retained transcript |

An incomplete selector expires after one second without a following byte.
Expiry discards only the pending prefix, so the next byte is fresh input
rather than a selector suffix; an expired prefix never reaches a shell or
crosses a session or maintenance boundary. A suffix delivered within that
second remains valid across input batches.

Only the selected view receives input. A partial login entry is erased when switching.
Each live session retains 16 KiB of display bytes; loss is marked. A busy or
hidden session is drained fairly so its output cannot block keyboard selection.
The selected session's output is never discarded for a slow console: sshd reads
it only while its display queue has room (8 KiB), so the program's writes wait
in its pipe instead. Input, selectors, the other session and SSH are not held
back. Ungated echo and notices may exceed the queue by a further 8 KiB; beyond
that the newest such bytes are dropped and counted
(`[terminal output lost: N bytes]`), never queued program output. A hidden
session, or the selected one during kernel maintenance, writes only to its
transcript. When the selected session's shell exits, sshd keeps reading its
pipes to end of file under the same backpressure and shows the rest before
`Session ended`. Ctrl-C, logout, shutdown, or a console that accepts nothing
for 5 seconds (30 seconds in all) abandons that drain; the bytes not shown are
counted as `[session output discarded: N bytes]`. A writer that outlives the
shell and holds the pipe open is covered by the same bounds. Kernel diagnostics stay on the kernel log path, with overwritten
records counted, and fatal output is written directly.
The local terminal uses `TERM=absd-xterm` when its dimensions are known and
`TERM=dumb` otherwise. Its initial dimensions are unknown (0 by 0);
`terminal-size` reports that observation. COLUMNS and LINES are published only
when actual dimensions are known. Shell children inherit terminal observations
through the existing metadata channel. Commands can change terminal input and
output modes; shell end restores the line discipline. Terminal resize, process
groups and job control are not implemented.

Backspace/DEL erases a character, Ctrl-U erases the input line, Enter submits
it, and Ctrl-C clears the input line and interrupts the shell's current
foreground command over the existing control channel. The shell remains alive.
If a command prints while you are editing the next line, the console separates
the result from the partial line. It redraws your draft at the shell prompt
or after 100 ms of quiet so you can also answer a waiting program. A longer
pause within a result can still allow editing to appear between bursts.

Ctrl-D after text submits it without a newline; Ctrl-D on an empty line closes
stdin permanently for that session. Logging out, EOF followed by shell exit,
or a shell fault closes private pipes, ends the session through the existing
bounded END protocol and releases its filesystem binding. After one second a
fresh login may start a fresh shell. No credentials, input or old transcript
are replayed into the replacement. Foreground jobs are session-bound;
deliberately detached jobs are not supported. The pre-existing forced-END
fallback can leave adopted processes, but releases their filesystem authority;
init reaps terminal orphans. This is not a process-tree termination guarantee.

## Recovery independent of services

After a power cut, an installed system may offer `recovery>`. Type
`recover` within 60 seconds to resume from the last committed files.
Type `stop` or let the timer run out to enter read-only diagnostics
without writing to the disk. At `diagnostics>`, type `retry` for a fresh
offer, then `recover`. See the
[installed recovery and inspection instructions](NATIVE-INSTALLER.md#recovering-after-an-interrupted-boot).

Ctrl-] k is handled by init before keystrokes enter the worker pipe. It requires
neither FSD nor the logger, network stack, SSH listener, compositor or shell.
Physical Console possession explicitly grants only this kernel diagnostic read
view; it grants no shell or machine mutation. It prints bounded, sanitized
kernel log records with gap/truncation markers. Ctrl-] r resumes a working
worker's selected view. Maintenance keystrokes never reach a retained shell.
Service stdout/stderr use their captured logging streams rather than writing
asynchronous messages over the local command being entered.

SSH-specific startup failures (configuration, keys, entropy or networking)
enter local-only operation when the file server and enrollment remain usable.
If boot identity is valid but fresh randomness is unavailable on first boot,
the file server defers creation of the SSH host key. Use the local console.
Reboot with working randomness to retry automatically. Explicit host key
regeneration still requires fresh randomness before the server can start.
A disabled NIC also leaves a running local session usable; it does not clear
driver quarantine. An authenticated operator can request an ordinary reboot.

Worker or file-server failure stops the essential services using init's
bounded cleanup. After readiness, the existing durable recovery budget permits
a visible reset. Before readiness or after budget exhaustion, a local-enabled
image holds read-only maintenance. This view grants no unauthenticated reboot
command; returning from that held state requires an external operator reboot.
No reset is described as an in-place service repair. Input relay overflow
discards the pending line and injects Ctrl-C to stop a partial command.

## Integration and replacement boundary

This changes startup composition, not live replacement. Role 19 is a dedicated
write-only worker-to-init terminal pipe and is never inherited by shell
children. Init retains the physical input authority. Producer/consumer golden
bytes are `user/tests/vectors/local-terminal-startup.hex` in the kernel and
`broker/vectors/local-terminal-startup.hex` here. Older runtimes reject the new
role rather than accepting an unnamed handle. Images must pin the matching
kernel/platform pair; no live transfer or downgrade compatibility is claimed.

Host tests cover routing, editing, EOF, interruption dispatch, authentication,
exhaustion/backoff, logout, shell death and bounded history. Actual foreground
interrupt/cleanup and no-NIC/dead-FSD observations must be checked on the
composed operator image. Serial-QEMU success does not establish the test machine usability.

The served profile reserves six FSD session channels for the two local shells
(three channels each). Four SSH shells use twelve separate channels; remote
logins cannot consume the local reservation. Each shell receives a primary
channel and two spares for redirected concurrent children. Admission refuses
a shell unless its complete group is available. Logout returns the group only
after FSD acknowledges release. This reservation protects channels, not
unbounded process or pipe use by an explicitly spawning command.

The kernel profile provides 32 process slots, 128 handles per process,
128 pipes and 32 cells. A single spawn still transfers at most 64 handles.
Four services, six shells and three foreground children per shell occupy
28 process slots. Larger workloads receive ordinary resource refusals.
`ps` obtains the actual table bound from the kernel; on older kernels without
the capacity query it reports an unavailable census. Older `ps` binaries that
assume sixteen slots can miss processes in the upper half of this profile.
`sysinfo` prints both current occupancy and the kernel's reported limits.
