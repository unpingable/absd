# Preview 5 operator handbook

Use the [installation guide](INSTALLATION.md) for a new machine and
the [quickstart](QUICKSTART.md) for a first session. Work in
`/home/operator`. Keep backups outside the guest. Use new names for
downloads, examples and saved copies.

## Check the network

Run `network`, `net-status -v`, `netstat -i` and `config show net-access`.
Check the selected adapter, carrier, lease, gateway, listener and sample
age separately. If there are several ports, verify the selected MAC
again after hardware changes or restart. A local console remains useful
when DHCP is unavailable. A restricted guest can have an address and no
route to the Internet.

For a routed system with permission, try `net host example.org`.
From the local console, `net ping ADDRESS` checks one numeric private
IPv4 peer on the attached network if policy permits. Replace ADDRESS
with a real peer. A missing reply is inconclusive. To collect a short
report, run `net-status --report > network.txt` and review it before
sharing. Check `date --status` and `net https-fetch --trust` for TLS
trouble. Do not disable verification to get past an error.

## Bring in software

Start with `ls /bin`, `man -k archive`, `which cc` and `pkg list`.
To add software, obtain a compatible source file or ABSD package and its
expected SHA-256 through a trusted channel. Use matching release files
and check the notices. The following examples use **separate** files
`longest.c` and `cal.tgz`. If you lack those materials, use the
[offline compiler exercise](DEVELOPER.md) instead.

Choose one transfer route.

- **Direct HTTPS.** In the guest home, run `net https-fetch URL longest.c`
  with the actual direct HTTPS URL. Repeat for the package with its own
  URL and filename. The service must supply a content length of at most
  4 MiB. The direct form refuses redirects and chunked responses.
- **GitHub release assets.** Use the [two-stage download](#download-a-release-asset)
  for one eligible redirect. Both names need explicit permission. If
  either is unavailable, transfer a verified copy from your workstation.
- **Enrolled SSH.** With a reachable host and verified keys as described
  below, run `sftp -P PORT -i operator-key operator@HOST` on the workstation
  using your actual endpoint and client key. At the SFTP prompt run
  `put longest.c`, `put cal.tgz` and `quit`. Relative paths start in
  the operator home. Use `get` in the opposite direction for backups.
- **Isolated QEMU transfer.** Use the [host steps](#isolated-qemu-transfer)
  below. No SSH enrollment or external listener is needed.

After transfer, run these commands in the guest.

```sh
cd /home/operator
sha256sum longest.c
sha256sum cal.tgz
```

Compare both complete values with your independent records. Stop on any
mismatch. An interrupted upload can leave a partial file. Retry under a
fresh name after diagnosing the problem. Read `more longest.c` before
running it. For the example that counts the longest input line in bytes,
excluding the newline, try

```sh
cc longest.c -o longest && echo abcdefghijklmnopq | ./longest
```

Expect 17. Supply your own text or use `./longest < longest.c`.

## Download a release asset

Use a routed connection. Check the policy for both `github.com` and
`release-assets.githubusercontent.com` on port 443. Obtain a public
release link and a trusted SHA-256 separately. For the calendar example,
use this route only if the package itself is a separate release asset.
A URL for the whole system or software archive will not work here.
For the bundled example, use the isolated transfer below. Otherwise
replace URL and DIGEST below with the quoted release link and 64 hexadecimal
digits. Start in your home directory with an unused output name.

```sh
url='URL'
sha='DIGEST'
host=release-assets.githubusercontent.com
net https-fetch --redirect "$host" "$url" | net https-fetch --follow "$host" "$sha" cal.tgz
```

Keep the pipeline intact. Its intermediate URL may contain a temporary
download token. Each stage checks the certificate for its own host.
The first response must be an empty HTTP 302 with an absolute HTTPS
location for the specified host. A second redirect or a digest mismatch
prevents the final file from being published. Check the file with
`sha256sum cal.tgz` before [installing it](#install-a-local-package).
See `man https-fetch` for the limits.

## Isolated QEMU transfer

On the trusted workstation, power off the guest using `shutdown`.
In the directory with your VM, place the checked [offer.py](offer.py)
from the source download beside the disk and put only the two checked
example files in a new subdirectory named `kit`. Keep this directory
under your control. The helper reads a request on standard input and
offers only those two names. It needs Python 3 on the host.

In the [Bash launcher](INSTALLATION.md), replace the line beginning
with `-netdev` with this one. Retain the trailing backslash.

```bash
    -netdev user,restrict=on,id=lan0,guestfwd=tcp:10.0.2.100:80-cmd:/usr/bin/python3\ -IB\ offer.py -device e1000,netdev=lan0 \
```

Redefine the function and run `start_absd_guest` without installation
media. This example assigns the mirror address on the default QEMU user
network. It requires DHCP and permission for local HTTP to that address.
No other guest needs that address. In the guest, check
`config show net-access` and use

```sh
cd /home/operator
net fetch http://10.0.2.100/longest.c longest.c
net fetch http://10.0.2.100/cal.tgz cal.tgz
```

HTTP is unauthenticated. Perform the [digest checks](#bring-in-software)
before use. For a refusal, check permissions and filenames or use an
enrolled transfer instead. Restore the original launcher line for the
next boot to stop offering the files.

## Install a local package

For the calendar example, substitute the trusted **archive SHA-256**
for DIGEST. Read the inspection output before installing. Check the
name, target, release, ABI, authority and source declarations. The
observed example used x86_64-unknown-absd, kernel ABI 2, app ABI 1,
C ABI 2 and standard I/O only. A digest verifies bytes. It does not
authenticate the publisher.

```sh
pkg inspect cal.tgz DIGEST
pkg install cal.tgz DIGEST
pkg list
```

After a digest error, stop and check the origin and transfer. Inspect
`pkg list` before retrying with a verified copy. For an interrupted
installation inspect `pkg status` and consult `man pkg` about
`pkg recover`. Installation alone does not choose or run a version.

Replace ID with the **artifact ID** printed by a successful install,
also shown in the list. This differs from the archive digest.

```sh
pkg info ID
pkg select cal ID
pkg run cal -- 12 2026
sync
```

Expect December 2026. After an orderly shutdown and restart, repeat
`pkg list` and `pkg run cal -- 12 2026`. Selecting another version keeps
a previous selection where available. `pkg rollback cal` swaps those
references for future runs. `pkg deselect cal` clears the selection
without deleting the files or undoing program output.

## Enable remote access only if needed

The isolated launcher provides no inbound route. On a reachable network,
keep the local console open. Run `help ssh`. For an Ed25519 public key
already on disk use `ssh-enroll file PATH`. Alternatively serve the public
key as `/key` on port 8080 on a trusted client if policy permits.
Use `ssh-enroll CLIENT_IP` with its actual IPv4 address. Keep the private
key on the client. Compare the full fingerprint to
`ssh-keygen -lf operator-key.pub` on that client. If different, run
`ssh-enroll cancel`. Only on a match use `ssh-enroll confirm CODE`
with the displayed code.

Check `svc status sshd` and `net-status`. Compare the host fingerprint
from `grep SHA256 /var/log/sshd` on the console before accepting the
host on the client. Stop on an unexpected change. Test a new session
before closing local access.

An SSH command started in `/` on this candidate. Use an absolute path
such as `/home/operator/longest.c` or change directories first. Relative
SFTP transfers started in `/home/operator`. Check with `pwd` in each
session. After enrolling a key, verify you can reconnect after a clean
shutdown and restart before relying on remote access.

Read `man config` before applying settings.
A transport trial can revert, while changed credentials take effect
without that safeguard.

## Recover a file

Check `versions status`. On a fresh installation, try this in the
operator home with an unused name inside the protected directory.

```sh
cd /home/operator
echo first > Documents/draft
echo second > Documents/draft
versions list Documents/draft
```

Substitute an actual version number for N. Run
`versions preview N Documents/draft` and review the differences.
If you want that copy, use `versions restore N Documents/draft` and
confirm. Read `cat Documents/draft`. Check `df` for space before
restoring. See `man versions` for limits, named saves and reclamation.

## Recover a session

- **Desktop.** Open `graphical mwm` locally. F2 selects the editor, F3
  the terminal, F5 the task list and F6 cycles visible windows. F7 changes
  layout. At the recovery view, release held keys and tap F9. Inspect
  surviving edits, save with `w FILE` and close ed with `q`. Use F5 then q
  to leave MWM. Repeating that request with an editor open can discard
  changes. Back in the shell run `why graphical`. A fresh launch after
  whole-session loss starts with new buffers.
- **Broken startup script.** Select **Safe mode (local login, network off)**
  for one boot. Sign in normally. Networking, graphics and automatic
  profile loading are skipped. Check `health`, `config show` and
  `cat /home/operator/.profile`. If the script is responsible and the
  destination is unused, run
  `mv /home/operator/.profile /home/operator/profile.saved`.
  Restart normally with `reboot`. Verify sign-in before restoring any
  lines. Safe mode cannot reset a lost password. **ABSD with one processor**
  selects one CPU for this boot. Use it for low-address applications
  running under the Linux compatibility supervisor. Restart normally to
  restore automatic processor selection.
- **Interrupted shutdown.** At `recovery>` enter `recover` within 60 seconds
  to resume from committed files. Recent work can be lost. Choose `stop`
  or wait for read-only diagnostics if unsure. At `diagnostics>`, `retry`
  brings back the offer. If the disk remains unavailable, preserve it
  and the exact diagnostic. Reinstalling on it destroys data.

## End work

Save changes in every session. Use `exit` to sign out of a shell.
Use `sync` to commit accepted writes. Check any failure before continuing.
Use `shutdown` to end all sessions and power off, or `reboot` to restart.
Wait for completion. A request being accepted doesn't prove storage has
stopped. Preserve any failure message. Avoid interrupting QEMU during
normal use. On the tested VM the serial log reported
`Network shutdown could not be confirmed.` The system disabled bus
mastering but could not verify the end of pending network transfers.
Wait for the switch-off message or automatic power-off. See `man shutdown` and [known limits](LIMITATIONS.md).
