# What you can do with ABSD Developer Preview 5

Start with [your first session](QUICKSTART.md) or compare
[Preview 4 and 5](CHANGELOG.md).

## On the December 23 installer

Run `release` at the prompt. Look for `absd-preview-5`. The 96 commands
below match the installed files on the x86-64 image with SHA-256
`16db26a7a1709e633a924f373d82c87cd074a1a606d36edddf5aacfba277a907`.
The examples here used QEMU 8.2.2 with KVM, UEFI and a new SATA disk.

**Make something and keep it.** After local setup, the operator edited,
compiled and ran a C program, saved a note in MWM and read it in a
terminal. Both files survived shutdown and restart. A separate transfer
brought in the software kit's line-length program and calendar package.
The line counter reported 17 for a 17-byte line. The selected calendar
printed December 2026 again after reboot. Try the
[developer exercise](DEVELOPER.md) and [software transfer](OPERATOR.md#bring-in-software).
Check the echoed input before pressing Enter, especially long digests.
Earlier tests with a fast simulated USB keyboard lost or repeated keys.

**Try the same level three ways.** Select **ABSD with one processor**
at startup. Use the separate games archive and follow its `games/LAUNCH.md`.
On one installation, the native engine, a supervised Linux executable
and DOS SMMU running in DOSBox all started Freedoom Phase 1, E1M1.
With a USB keyboard, hold Right Ctrl to fire and release it.
The ammunition count fell from 50 to 45 in each run. Hold Up to move,
tap Space to use, turn with Right and quit with F10 then Y.
Each route returned status 0 and launched again on the same boot.
A separate serial interrupt ended DOSBox with status 130 and returned
display and input to the console. With two processors active the Linux
program was refused and the shell remained usable. The installer
includes no game data. Sound, mouse control, scaling, Quake and
physical machines were outside this exercise.

**Recover a draft.** In a separate session on a copy of the installation,
the operator saved two versions of a file in Documents. Declining the
restore kept the second version. Confirming it brought back the first.
Read the [operator handbook](OPERATOR.md) before replacing your own files.

**Transfer work.** An enrolled SSH key worked after restart. An SFTP
upload and download preserved the source file. The [two-stage HTTPS download](OPERATOR.md#download-a-release-asset)
retrieved a 7,678-byte Preview 4 release file from GitHub through a
single redirect. The guest checked certificates at both destinations
and verified the expected SHA-256. An unexpected host, a wrong digest,
an ungranted destination, a missing network grant, plain HTTP and an
expired certificate all prevented the requested download. The direct
command refused the long redirect response. This test used restricted
network forwarding and an explicit policy for both hosts.

## Earlier rehearsal on development build B

The following detailed examples record the earlier `p5-dev-b` rehearsal.
Each row describes an observed result in a graphical-console KVM guest
with a new SATA disk. The first session ended in power-off. The next
session used the same installed disk without the installer.

| Activity | What happened | How to check your copy |
| --- | --- | --- |
| Set up a computer | The installer listed the target, rejected an invalid name, accepted a corrected one and reported completed flush and readback. Local password sign-in worked on both starts. | Compare the name from `hostname` and the version from `release` after starting again. |
| Discover software | Shell help led to the software manual. The command directory included the compiler, package tool, editor and window manager. The initial package list was empty. | Try `help`, `man software`, `ls /bin`, `which cc` and `pkg list`. |
| Work with text | A shell pipeline fed a native program. An awk expression returned 42. Reading a manual into a file and searching it found installation instructions. | Try `awk 'BEGIN {print 6*7}'` and `man software \| grep install`. |
| Compile a program locally | The resident compiler built a new C file. Its executable ran before and after power-off and after leaving graphics. | Follow [the compiler exercise](DEVELOPER.md). |
| Check connectivity | DHCP supplied an IPv4 address. The sample showed link up, no gateway and an inactive SSH listener. The HTTPS client identified its built-in trust store. | Run `net-status` and `net https-fetch --trust`. A local address alone says nothing about Internet access. |
| Bring in new source | A local HTTP transfer supplied a separate C source file. After a digest check and compilation, a 17-byte line produced 17 before and after power-off. | See [the line length exercise](OPERATOR.md#bring-in-software). |
| Try an independent binary | The calendar was absent initially. A wrong archive digest failed and left the list empty. The correct one permitted installation. Selecting its artifact and running it displayed December 2026, including after power-off. | See [the calendar exercise](OPERATOR.md#install-a-local-package). |
| Switch to graphics | Two ordinary MWM launches displayed the desktop, quit with status 0 and returned to the working console. | Start `graphical mwm`, press F5 then q, run `why graphical` and open it again. |
| Recover an editing session | After a manager interruption and restart, the editor retained an unsaved line. The old quit confirmation was cleared. A new explicit discard returned to the console. | Use F9 at the recovery view. Check the buffer with `1,$n` in ed. This covers replacement of the manager while the clients survive. |
| Finish work | Both shutdowns drained storage and quiesced input. The first session's files and package choice remained usable on the next boot. | Save, run `sync` and `shutdown`, wait for power-off and boot from disk. |

The two software examples used matching external files on an isolated
link. They are absent from a fresh installation. A public download,
a source edit after transfer and authentication of a package publisher
were outside that exercise.

## More tools in the installed system

The following facilities are documented by the installed manuals and
command listing. They have different prerequisites. Presence in this
table does not imply an end-to-end test on this installer.

| Task | Starting point | Scope |
| --- | --- | --- |
| Learn the shell | `help shell`, `man absd-sh`, `command -v shutdown` | Recall and edit lines, quote arguments, redirect streams, compose pipelines and scripts. `which` only looks for external commands. |
| Explore the machine | `hinv`, `sysinfo`, `uname`, `uptime`, `date --status` | Distinguish discovered hardware, active resources, elapsed boot time and the source of civil time. |
| Organize files | `pwd`, `mkdir`, `cp`, `mv`, `ls`, `stat`, `find`, `realpath` | Work under `/home/operator`. Base commands and release resources are read-only. |
| Inspect unfamiliar input | `file`, `hexdump`, `od`, `strings`, `cmp`, `sha256sum` | A file signature comes from a short sample. Compare a full digest to an independently trusted value. |
| Edit and review | `ed`, `more`, `diff`, `patch`, `rg`, `grep` | Line editing and text searches. Inspect patches before applying them to a working copy. |
| Process tables and streams | `awk`, `sed`, `cut`, `join`, `paste`, `sort`, `uniq`, `tr`, `wc`, `tee` | Read each command's manual for supported options. |
| Preserve files | `versions status`, `versions list`, `tar`, `du`, `df` | Fresh installs keep bounded Documents history. Named saves consume space. Keep a separate backup. |
| Build a small project | `man cc`, `man make`, `man porting` | Compile objects, link static native programs and run recipes within session limits. A host SDK is separate. |
| Manage local software | `man pkg`, `pkg status`, `pkg list` | Inspect and verify local archives, select versions, roll back a selection or recover interrupted staging. No repository search or dependency solver. |
| Inspect activity | `ps`, `ps -A`, `top`, `absd-top`, `fuser` | Visibility depends on diagnostic rights. An open lease records a grant, not necessarily a live user of the file. |
| Explain resource use | `man alibi`, `man who`, `man effects`, `man owe` | Inspect recorded observations, authorization and outstanding work. Missing evidence can give an unknown answer. |
| Diagnose the system | `health`, `svc status`, `logs`, `dmesg`, `why storage` | Check individual services and recorded events. The storage question checks for zero free data blocks. |
| Inspect networking | `network`, `net-status -v`, `netstat -i`, `ifconfig`, `interfaces` | Look at the selected adapter, carrier, frame counters, address and listener separately. Check sample age. |
| Test a destination | `man host`, `man ping`, `man https-fetch` | Policy governs requests. Forward IPv4 DNS, local private IPv4 echo and direct HTTPS file retrieval answer different questions. |
| Connect remotely | `help ssh`, `man afterboot`, `man absd-sftp` | Optional key enrollment and reachable transport required. A fresh local setup keeps SSH off. |
| Change settings | `passwd`, `hostname`, `config show`, `man config` | Some transport changes support timed trials. Credential changes need separate care and have no automatic trial rollback. |
| Work in windows | `man mwm` | Focus, move or hide the shell and line editor, switch layouts, consult the task list and return to text. |
| Recover or restart | `man local-console`, `man shutdown`, `man reboot` | Separate remedies for a broken profile, a power cut and an ordinary restart. |

## Find a program by task

The installation manifest lists 96 entries in `/bin`. This list includes
alternative commands for the same task. Shell commands such as `help`
and `graphical` are separate. Presence on disk does not establish that
a device is available or that your session has permission to use it.

| Task | Installed commands |
| --- | --- |
| Write, build and install | `cc`, `make`, `ed`, `diff`, `patch`, `pkg`, `versions`, `release` |
| Use the console and desktop | `absd-sh`, `sh`, `echo`, `env`, `printenv`, `expr`, `man`, `more`, `printf`, `pwd`, `sleep`, `terminal-size`, `test`, `mwm` |
| Search and transform text | `awk`, `cat`, `comm`, `cut`, `expand`, `fold`, `grep`, `head`, `join`, `nl`, `paste`, `rg`, `sed`, `seq`, `sort`, `split`, `sponge`, `tail`, `tee`, `tr`, `unexpand`, `uniq`, `wc`, `xargs` |
| Work with files and disks | `basename`, `cmp`, `cp`, `df`, `dirname`, `du`, `file`, `find`, `ls`, `mkdir`, `mv`, `realpath`, `rm`, `rmdir`, `stat`, `sync`, `tar` |
| Check data and inspect binaries | `base64`, `cksum`, `hexdump`, `od`, `sha256sum`, `strings` |
| Inspect the machine and running programs | `absd-top`, `date`, `dmesg`, `fuser`, `health`, `hinv`, `logs`, `ps`, `sysinfo`, `top`, `uname`, `uptime`, `who` |
| Inspect access and explain outcomes | `access`, `alibi`, `effects`, `owe`, `why` |
| Inspect connections and transfer files | `absd-sftp`, `fetch`, `host`, `https-fetch`, `ifconfig`, `interfaces`, `net-status`, `netstat`, `ping` |

## Earlier game results on build B

On another fresh installation, the native Doom port and a DOS game under
DOSBox loaded the same Freedoom level. Both responded to movement keys
and returned to a usable console after F10 and Y. The DOS session needed
a writable directory at `/home/operator/doom-dos`. The Linux executable
could not start on this build. The installer includes none of these games.

Sending an interrupt over the serial console ended the DOS session with
status 130. The journal recorded revocation of display and input access.
USB Ctrl+C did not end the game in this test. After an interrupted shutdown
the maintenance screen validated the committed filesystem. Typing
`recover` at the prompt allowed another login. Save work before leaving
graphics and use `shutdown` at the shell.

## What to plan around

Read [known limitations](LIMITATIONS.md) before relying on persistence,
networking, software compatibility or a hardware feature. In particular,
a manual for a device or application interface does not mean a working
device or a third-party application comes with this installer.
