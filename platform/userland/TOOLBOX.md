# Operator toolbox inventory

## Current state — November 22, 2026

This section supersedes the availability claims in the dated inventory below;
it does not replace its historical results. The accepted local development
baseline is merge74: kernel `0bbed75c696acdfa73d7c69019d2f91b1a7cdb6c`,
platform `19697f22a3863118cadf529d79d842e012e12d13`. Candidate merge75 is
kernel `d39c1b55d2d12dc40a3b2c1c7d8c10d9a9a3911f`, platform
`a17630f2960df484512ec55c874412ed989caca0`; it is **unlanded**, with
`appnet-wire` still failed. Both use utils
`ed288eefc9d7322f4ff7c1aaf19b5a779a9e9542`. Candidate observations are not
baseline acceptance or a release claim.

At both platform pins, [the operator catalog](../scripts/operator_image.py)
declares the same **79 names and 78 installed executable paths**. There are
37 native commands, `absd-sh`, copied aliases `sh` and `why`, the shell-only
builtin `authpath`, and 38 ports. Of the ports, eight are Rust ports and
30 are [source-bound C ports](PORTS.tsv). Regenerated digests do not add
commands. The opt-in `https-document` and the private native-C composition's
`cc` are outside this default catalog; their presence must be established for
the selected image. Private compiler use does not clear the distribution
hold in absd-coord #121.

Since those pins the catalog has gained the `sponge` C port: 39 ports, 31
of them C, for 80 names and 79 installed paths. The release image builder
also installs [`https-fetch`](../docs/NATIVE-HTTPS-FETCH.md) when it is
given that client's build receipt, which makes 81 names and 80 paths. Like
`https-document` it is outside the default catalog. It needs the session's
network grant, which a newly installed machine has for port 443, and
trusts its built-in root store unless the image pins an issuer.

The catalog is consumed by image construction, manual coverage and the
operator matrix. Both exact-pair operator matrices checked the installed
command set and manuals, plus selected SSH file, log, persistence and recovery
workflows. Merge74's accepted operator matrix records 117 checks. Merge75's
operator and C-kit cells passed; its full candidate did not. These are native
observations of those tasks, **not all-utility semantic coverage**. A host
build, ELF check, Linux reference case or mock child is separately labeled
host evidence. [The porting record](README.md) retains that distinction.
Historical SSH results below keep their original pairs and trust limits;
they are not fresh execution of regenerated candidate bytes.

### Current operator questions and visibility

The observer column is the minimum intended existing scope, not a new grant.
An ordinary session has its existing file mounts and command authority;
command discovery never grants wider inspection or resource management.

| Operator question | Current operation and evidence | Minimum observer; refusal or unknown | Existing owner and disposition |
| --- | --- | --- | --- |
| Identify the boot, release and available resources | `release`, `uname`, `uptime`, `df`, `stat`, `sysinfo`; selected native C-kit rehearsals query `sysinfo` | Ordinary session for available facts; the capacity observation requires Diagnostics READ. `sysinfo` still prints `limits: unknown (kernel capacity query refused: -1)` and exits 1 when that query is refused. Reader acceptance is not a grant. CPU%, per-process RSS, pressure and unseen consumers must not be invented. | Existing; absd-coord #148, measurement #49; ordinary-session observation scope remains unresolved under #53/#235. |
| Inspect work and explain an authority refusal | `ps`, `alibi`/`why`, `owe`, `effects` are cataloged native interfaces | Only the caller's granted query scope. Process identity, ancestry, service ownership and authority are different facts; handle counts do not establish a complete file/socket-holder inventory. | Existing bounded views and native candidates; [absd-utils #2](https://github.com/unpingable/absd-utils/issues/2), #134/#162/#163. |
| Read service activity and recent failure | `dmesg`, `logs`, retained `sshd`/`fsd` projections; native operator checks cover timestamps, rotation and persistence | Existing authorized journal view. Retention is bounded, gaps remain visible, and successful flush is needed for persistence. A retained line is not current readiness; complete fault or abrupt-loss history is not promised. | Existing; #145/#147/#148. The old blanket retained-log failure is historical. |
| Read a long manual or file | `man`, `more`, and text slices are installed | Managed interactive foreground keys for paging; ordinary byte streams otherwise. [more(1)](../man/more.1) is forward-only Space/Enter/q, default 20 lines with size unknown, 80-column rendering and no retained page history. `-n` selects 1..64 lines. No backward search or full-screen `less` equivalence is claimed. | Existing bounded pager; absd-coord #76, #133/#148. Pager host controls do not establish a new exact-pair interactive trial. |
| Move files over SSH | SSH streams and the `absd-sftp` server are present; [afterboot(8)](../man/afterboot.8) documents client OpenSSH `sftp` and default modern `scp` | Existing authenticated session and file mounts. Relative SFTP paths start in `/home/operator`; legacy `scp -O` and metadata preservation are unsupported. No native outgoing SSH/SCP/SFTP client follows from server support. | Existing server and workflow owner #148. The old no-subsystem assertion is superseded. |
| Process text and files with familiar tools | `find`, `grep`, `rg`, `sed`, `sort`, `diff`, `patch`, `tar`, developer text tools and the earlier #53 slices are installed | Ordinary session in its mounts and bounded runtime. Consult each manual and [declared divergences](divergences.tsv); installation, historical utility trials and current all-option semantics remain distinct. | Existing portable-source toolbox; #53/#148. Prefer reuse, not a native rewrite. |
| Invoke a command over paths or an explicit environment | `xargs` and `env` are installed and use shared [spawn custody](../cports/spawn/absd_spawn.h) | Existing accounted spawn profile and inherited cwd/stdio/environment; sequential children, at most 32 arguments after argv[0], bounded environment and 8 KiB startup record. Oversized spawn records or unavailable accounting refuse rather than silently skipping work. | Existing #230 and dev-userland lane. Latest retained native packet is **NOT SENT**; accepted offline apparatus is not native acceptance. Earlier apparatus failures remain failures. |
| Run build recipes | Installed pdpmake uses the [shared accounted child path](../cports/pdpmake/README.md); `cc` is private and optional | Existing accounted profile, selected shell and declared adapter bounds. Host planning/mock checks are not native recipe execution. Parallel/recursive/archive assumptions must follow the documented supported profile. | #230/#197 and the same native env/xargs/make occurrence; do not duplicate that lane. |
| Inspect and configure the network | `interfaces`, `ifconfig`, `netstat`, `net-status` are installed; `route` is not in this catalog | Existing observer/configuration rights only. Retained network facts are not current reachability; missing carrier/speed/counters stay unknown. No arbitrary sockets, packet capture, `nc`/`dig`/`curl` or native outgoing client is implied. | absd-coord #158, #156; ordinary bounded network access absd-coord #225. |
| Edit, script and use larger portable applications | `ed` exists; `awk`, a visual editor, `gzip`, `jq`, `git` and `rsync` are not in this default catalog. Lua/SQLite have C-port inputs but no ordinary catalog entries. | Ordinary bounded application profile if selected. A port campaign is not `/bin` installation, UTF-8 handling is not a general locale/collation profile, and an old unresolved symbol is not automatically a missing native primitive. | Useful portable toolbox remains a product outcome under Userland U1/#148/absd-utils#2; #133 terminal/shell, #197/#230 build work. |

The current `sysinfo` reader accepts only its declared partial response, with
all other used sources present. It does not turn status 1 into a successful
complete observation. The dedicated env/xargs/make campaign's separated
product/apparatus packet was accepted offline after provenance refusals; its
latest retained checkpoint has no successful new native case counts. Do not
turn those failures or a NOT SENT packet into a utility pass.

### Pinned headless subset and acceptance sketches

Use the accepted merge74 pair above for a new baseline task observation;
a merge75 observation must retain that candidate's separate identity and
unaccepted disposition. The initial headless subset is: identify boot/release
and available resource facts; inspect an allowed process/service and its recent
failure; create, search and copy files in the session's own directory; read a
long manual; and explain a refused network operation within its existing
grant. The operator matrix already observes selected command discovery,
manual/file, log and recovery tasks. Resource pressure, full holder coverage,
interactive paging and new native spawn-tool cases need their own observations.

These are falsifiable sketches for the existing selected rows, not reports
that the tests ran or permission to launch them:

- Record the exact boot and selected release before and after an ordinary
  file/manual/log task. A known available fact must agree with its actual
  source. A missing measurement must remain unknown; no zero CPU%, pressure
  or globally complete holder result may replace it. A refused capacity query
  must retain its documented diagnostic and status.
- Compare an already authorized observation with the same query from a caller
  lacking its required read grant. The latter must refuse without acquiring
  authority. Do not broaden a session's grant simply to make a toolbox check
  green; a pending observer-policy choice stays pending with its owner.
- Where the existing lifecycle fixture supplies a known process/service
  generation, retain its boot/incarnation, end or restart it through its
  authorized owner, and compare the successor. A stale or recycled identifier
  must not identify the successor or revive fenced rights. Lost observation
  is unknown, not proof that stop, recovery or revocation completed. If the
  selected interface lacks that observation, record the missing capability
  under #134/#162/#163 rather than invent a query.
- For an existing bounded network workload, compare its allowed peer/port
  with a denied peer/port and revoked or expired grant. Distinguish refusal,
  missing listener, link failure and stale retained state only where observed;
  no general `curl`, raw sockets or new endpoint authority is presumed. #225
  and #158 own the mechanism and interface evidence.
- For the selected pager, use input longer than its page budget, advance,
  quit and interrupt, then verify a usable prompt. Redirected output must be
  byte-exact without keyboard reads; a missing file must fail. Backtracking
  is outside this forward-only profile. Native env/xargs/make task outcomes
  remain with their existing frozen occurrence and accounting checks.

For each selected vertical, plan a Linux control with the same task inputs
and comparable permitted scope; compare the operator answer, bytes and status,
not command spelling or Linux implementation details. File/search/copy tasks
compare exact fixture bytes and expected success or failure. Manual/pager tasks
compare the selected text, advance/quit/error behavior and prompt recovery;
ABSD's declared rendering and forward-only limits remain explicit differences.
Process/service tasks compare a known permitted generation, denied observation,
restart and stale-identity outcomes; a Linux PID or procfs result does not
supply an absent native incarnation or grant query. Network tasks compare
permitted, denied and revoked peer/port outcomes within each declared policy,
not general socket equivalence. Unsupported native observations remain UNKNOWN.
These controls are acceptance sketches, not executed comparisons or a new gate.

Record each observation's source snapshot/sample time and declared coverage
and sampling interval where available. Otherwise mark those fields UNKNOWN.
A one-shot answer does not establish an interval: unobserved transitions
between samples, unseen actors and unsampled resource peaks remain unknown.
Do not equate counters from different reset epochs or coverage scopes, or
infer measured pressure from an unavailable sample. No sampler or complete
system-wide observation is added by this plan.

### What completes this inventory

absd-coord #53 can complete its
planning deliverable when this maintained matrix, pinned headless subset,
observer/refusal sketches and existing-owner reconciliation are accepted.
That is not graduation of the ordinary userland. The useful BSD/portable plus
ABSD-native product remains visibly owned by Userland U1,
absd-coord #148 and
[absd-utils #2](https://github.com/unpingable/absd-utils/issues/2), with
absd-coord #76 owning references,
#133 shell/terminal, #230 accounted spawn/build workflows, #197 private native
C, #225 application network access and #158 familiar network operations.
Missing directory-space/holder views, locales and useful absent portable tools
remain outcomes to select through those owners, not implicitly rejected work.
Hardware inventory remains with #171 and its device owners, later tracing
with #161, time with #42, and installation-manifest views with #28/#61/#150.

Native procfs, mandatory Linux compatibility, ambient inspection bypass and
a universal mutable query tree are not prerequisites. Keep the owner-selected
native boundaries and conventional upstream flags. No universal option parser,
new CLI framework, blanket JSON requirement, package manager, new implementation
lane or release gate is created by this update.

## Historical observations — November 5, 2026 (preserved)

Canonical task inventory for absd-coord #53; observed 2026-11-05. This is
an ordinary SSH toolbox inventory, not NetBSD parity or qualification.

Source inspection uses platform `0c4750bcbdf9740a8075b984fa9525978aeaa01d`
and kernel `94a014e6` as requested by the integration steward. The reference
available image is older: its MANIFEST names platform
`484a4419cbe885a6ee16784ec5809f218282eba9` and kernel
`4e0aa40eb9b7bd8b634bf37e0ecd0df380859f74`. Later source features are not
silently attributed to that image. New #53 work starts at platform
`2eb2240e34fffb566470b342edbb1d5be8f98228` / kernel
`82e470de1850b55fef0632cad248e5a18d8433ae`.

The #53 candidate is platform `64275922` on the same kernel. Its separate
image now installs `tr` and `dirname`; both passed the SSH checks below.
That candidate result does not add commands to the older #148 reference
image. E2 identifies this actual candidate SSH evidence; E1 identifies the
existing #149 trial of the reference image.

The first tranche is integrated at `dc3c981a`. The second #53 image is
platform `086c4d81` on kernel `82e470de`; it adds `tee` and `sleep`. E3
identifies its separate actual SSH evidence. It installs 49 commands and
66 rendered manual pages plus the index. These observations do not change
the older #148 reference image or claim the pending composed integration.

The current adaptation carries the reviewed tee/sleep packaging onto
integrated stderr/null base `bac8a3d6`, with the steward's throughput
commit to follow before final composition. Its own runtime is pending;
E3 continues to identify the original `086c4d81` image above. Both original
#53 provider occurrences used first-contact host-key trust followed by strict
pinning, without provider-console verification; their VMs and private keys
are retired. The retained engineering observations carry that limitation.

Evidence retained by the integration steward and the producing lanes:

- `toolbox-53-20261105/image-MANIFEST` and `image-contents.json`: read-only
  image declaration and independent filesystem read; all 51 actual release
  binaries match their declared hashes. Acquired over established Servo SSH.
- `operability-148-20261104/operator-trial149-evidence/`: actual interactive,
  reconnect and restart SSH transcripts and final black-box findings.
- `operability-148-20261104/offline-diagnostics01.json`: actual device-down
  console observations; these support local diagnostics, not an SSH claim.
- `toolbox-53-20261105/runtime01/`: candidate MANIFEST, consumed-buffer
  hashes, `SSH-RESULTS.json` (18 golden utility cases, both manuals, binary
  transfer and protocol refusals), and `interactive.typescript`. The
  interactive run also exposed the new manuals' single-quote example
  defect; corrected recipes were shown working on the same baseline shell.
- `toolbox-53-20261105/runtime02/`: consumed-buffer hashes, candidate
  MANIFEST and `SSH-RESULTS.json` (19 declared utility outcomes, both exact
  manuals, existing-file signal refusal, closed-stdout continuation,
  delivered timer observation, all new manual examples and fixture cleanup).
  `INTERRUPT-SLEEP.json` and its transcript confirm the sleeping child
  started and ended, status 130, and the session remained usable. E3 has
  28 checks; it is ordinary development evidence, not qualification.
- Platform `scripts/operator_image.py`, `src/bin/`, `man/`,
  `userland/PORTS.tsv` and `userland/DEMAND-SUMMARY.tsv`: image catalog,
  implementation, interfaces, exact C binary pins and existing portability probe.

In the table, **usable** means the named bounded task was observed in the
SSH trial (E1 or E2), or implementation and image exposure were checked but runtime
is explicitly **unverified** (S). A command name alone is never an execution
result. **Implemented, not exposed** means a real source implementation or
pinned upstream is present but the operator image does not install it.
**Broken** describes a concrete observed failure or incomplete behavior.
**Absent** means no operator entry point exists in this image/catalog.
Checks are repeatable recipes or acceptance sketches; unrun recipes remain
unverified. Writable test files belong below the operator's own home directory.

| Operator task | Current operation / source | Status and observation | Observable check and refusal/visibility limit | Disposition / owner |
| --- | --- | --- | --- | --- |
| Identify release and machine | `release`, `uname`, `sysinfo` | Usable, E1 | `release; uname; sysinfo`; release is served identity, not a hardware qualification claim | Existing; #148 |
| Inspect uptime and available memory | `uptime`, `sysinfo` | Usable, E1 | `uptime; sysinfo`; frame counts are live; CPU load, pressure, per-process RSS and CPU% remain unknown | Existing; #53, kernel measurement work deferred |
| See current processes | shell `ps`, native `ps -A` | Usable, E1 | `ps; ps -A`; per-row snapshots, PID scoped to boot; no argv/RSS/CPU% | Existing; #148/#133 |
| Inspect a service and recent failure | `status`, `health`, `dmesg`, `logs --volatile -u sshd` | Usable within bounded current-boot view, E1 | `health; logs --volatile -u sshd`; history is bounded and loss must remain visible | Existing; #148/#145/#147 |
| Read retained live service history | `logs -u sshd`, `logs --health` | Broken, E1: empty success while volatile records show activity; suppressed grows | Compare retained and volatile output after an SSH login; current failure does not imply all previous-boot history is absent | Fix already owned by #148/#147 |
| Inspect file/socket holders | no `lsof`/`fuser` equivalent | Absent | Catalog has no per-object holder query; process handle counts do not identify resources | Native candidate only after observer/API scope exists; deferred |
| List interfaces and link state | `interfaces` | Usable, E1 | `interfaces`; negotiated speed, jack mapping and duplex explicitly unknown | Existing; #148; hardware #146 deferred |
| Inspect configured address/route/listener | `net-status` | Usable retained observation, E1 | `net-status`; inspect age/stale notice; retained data is not current reachability | Existing; network owner |
| Probe an arbitrary TCP peer or DNS answer | standalone network probe programs, no installed `nc`/`dig` | Implemented, not exposed (test/demo programs), S | `ls /bin`; no ordinary composed-system probe command or operator grant | Native candidate; network owner, deferred here |
| Fetch an HTTP document | `fetch` (run as `net fetch URL [FILE]`, [fetch(1)](../man/fetch.1)) from the catalog after the pins above; optional `https-document`; no general `curl` | Installed, S; plain HTTP only and labelled unauthenticated. A new machine's default `net-access` policy allows ports 80 and 443 of public names; other ports need the operator's own rule | `net fetch http://HOST/ \| sha256sum`; a refusal names the policy decision; verify what was fetched against a digest obtained another way | Existing #225 client; HTTPS with a root store is separate work |
| Inspect filesystem capacity | `df`, `sysinfo` | Usable, E1 | `df`; reports served filesystem accounting, not host disk space | Existing; do not rebuild |
| Inspect file size and metadata | `stat`, `ls` | Usable exposure, S; individual metadata cases unverified | `stat notes.sh; stat missing`; refuse missing paths; no Unix UID/GID/mode or mount inventory claim | Existing; #53 |
| Find large directories | no `du`; sbase needs unresolved `fdopendir`, `fstatat`, `openat` | Absent; upstream implementation cannot link with current adapter | Existing demand row is deterministic negative; no guessed allocated-block accounting | Compatible port deferred pending adapter consumer |
| Create/copy/move/remove files and directories | `mkdir`, `cp`, `mv`, `rm`, shell redirects | Usable, E1 for trial file work | Within own test dir, create then `cp`, `mv`, `cmp`, `rm`; missing paths must fail; no permission emulation | Existing |
| Search names and text | `find`, `grep`, `rg` | Usable, E1 | `find . -name "*.txt"; grep -n text notes.txt`; quoted patterns and spaced names observed | Existing portable upstream |
| Replace, sort and deduplicate text | `sed`, `sort`, `uniq`, `cut`, `head`, `tail`, `wc` | Usable for observed pipeline, E1; full option surface unverified | `cat notes.txt \| sort \| uniq`; check actual output and status; consult per-command restrictions | Existing portable upstream/native |
| Translate/delete/squeeze characters | pinned unmodified sbase `tr.c`, candidate `/bin/tr` | Usable in #53 candidate, E2: 10 SSH cases plus interactive pipelines | Translation, deletion, squeeze, complement, UTF-8/classes, empty input and invalid arguments match host golden results; inherited streams only | Delivered compatible port in #53; absent in older reference image |
| Extract a parent directory in a script | pinned unmodified sbase `dirname.c`, candidate `/bin/dirname` | Usable in #53 candidate, E2: 8 SSH cases and interactive spaced path | Absolute/relative/root/trailing slash/spaced/empty strings and missing/extra operands match host golden results; no file opened | Delivered compatible port in #53; absent in older reference image |
| Save a pipeline while displaying it | pinned unmodified sbase `tee.c`, candidate `/bin/tee` | Usable in second #53 candidate, E3: 11 SSH cases plus two output/refusal checks | Append/truncate, binary EOF and partial-open errors match declared outcomes; `-i` refuses before opening an existing file; a closed stdout is diagnosed while the other 65536-byte file completes | Delivered compatible port in #53; absent in older reference image |
| Delay a script | pinned unmodified sbase `sleep.c`, existing `c/libabs/clock.c` delay, candidate `/bin/sleep` | Usable in second #53 candidate, E3: 8 SSH cases, same-boot timer observation and session interruption | Whole unsigned seconds only; zero and misuse outcomes match; `sleep 1` advanced 1154 delivered ticks in the observed session, not a physical clock-accuracy claim; Ctrl-C ended the child with status 130 and restored a usable prompt | Delivered compatible port in #53; absent in older reference image |
| Process tabular text with a language | no `awk` in image or pinned sbase 0.1 | Absent | No ordinary entry point; `cut`/`sed` cover some jobs, not an awk language implementation | Evaluate a portable upstream against the C-kit demand before importing; later #53 vertical |
| Inspect or set a command environment | `printenv` exists; sbase `env` needs unresolved `execve` | Inspection usable via existing tool; `env` command absent | `printenv`; full `env` must also invoke a child with an explicit environment, not just print variables | Existing inspection first; command-prefix semantics #133, compatible `env` deferred pending process adapter |
| Edit full-screen | no installed `vi` or qualified portable terminal profile | Absent | `ed` is observed working, but does not establish full-screen editing; identify real terminal/termios needs before selecting a port | Later compatible editor; coordinate #133 terminal owner |
| Move files over SSH | ordinary non-PTY SSH exec streams | Usable, E2: 8192 binary bytes round-trip unchanged | Client upload `ssh host "cat > /home/operator/f" < local`; download `ssh host "cat /home/operator/f" > local`; compare bytes/SHA256; preserve caller mounts | Existing, documented in afterboot(8) and operator matrix; #53 verified it |
| Transfer with SCP/SFTP | no SSH subsystem and no `/bin/scp` receiver | Absent, E2: legacy receiver exit 127 and SFTP request exit 255 | Unsupported protocols refuse; original transferred binary remains unchanged; no native SSH/SFTP client installed either | Protocol/FSD-bound server work belongs platform `ssh/`, existing #148 owner Codex 01a1a788; #53 owns inventory and client instructions |
| Apply commands to found paths | `find -exec` explicitly unsupported; no `xargs` | Absent; upstream xargs needs unresolved `fork`, `execve`, `waitpid` | Missing program/unsupported option must fail, not silently skip files | Deferred; no new shell/process API in #53 |
| Edit a small file | `ed` | Usable, E1; shell-manual recipe broken | Explicit editor prompt, append, `.`, write, quit, reopen; documented recipe omitted append terminator | Existing; docs fix #76/#148 |
| Read a long file comfortably | `head`, `tail`, `sed -n`; no `less`/`more` | Usable bounded slices; interactive pager absent | `sed -n "1,20p" notes.txt`; no full-screen terminal claim | Compatible pager candidate later; #133 terminal owner |
| Archive and restore | sbase `tar`, `cmp` | Usable, E1 | Create/list/extract own directory, then `cmp` original/restored; unsupported metadata modes documented | Existing; `gzip` absent/deferred |
| Run a small script with arguments | `sh`, `./script`, quoting/globs/pipelines | Usable, E1; shell/application paste routing broken | Script receives `first` and `two words`; paste `cat` and following input reproduces queued shell interpretation | Existing; paste repair #133/#148 |
| Read delivered command manuals | `man`, versioned rendered pages | Usable exposure, S; E1 exposes stale claims | `man ps; man ed`; docs disagree with image on global ps and sizing | Existing; #76/#148 corrections |
| Observe civil time | `date` | Usable exposure, S; clock correction not in this image | `date`; newer source #42 software clock/SNTP work is separate from accepted runtime | Existing; #42 owns pending fix |
| Commit and retain work across login/reboot | `sync -v`, persistent home, session-private `/tmp` | Usable, E1: same marker digest after reconnect and orderly restart | Write marker, `sync -v`, reconnect then coordinated restart; compare `sha256sum` | Existing; abrupt loss not assessed |
| Change network/SSH configuration with recovery | #148 config-recovery slice, not original image | Implemented, not exposed in this image, S | Needs candidate timeout/confirm/refusal SSH drill; source tests alone insufficient | Existing #134/#148 owner; no duplicate |
| Build/deploy from the target | no installed `make`, `git`, SSH/SFTP client, `rsync`, `jq` | Absent | `ls /bin` and manifest; cross-development support is not native tool availability | Later compatible ports; U5/#121 |

## First-hour priority and scope

1. Concrete observed logging, paste routing and misleading manual defects
   matter most; their active owners are #148/#147, #133 and #76. This lane
   supplies evidence and does not duplicate them.
2. Pinned sbase `tr` and `dirname` are now packaged and shown working over
   SSH, with source manuals and regression cases. The image/catalog and
   binary pins, rather than a new implementation, expose these operations.
3. Next in first-hour order: use the already working SSH file-transfer path;
   `tr`, `dirname`, `tee` and `sleep` are delivered in the two slices. Address `xargs`,
   `du`, `awk`, environment invocation and `vi` as their actual process,
   filesystem or terminal prerequisites permit. `dirname` was completed in
   this slice as the small existing counterpart to `basename`.
   The current probe covers 97 sbase utilities with 59 compiling, linking
   and passing the ELF gate. This is a portability observation, not a claim
   that those 59 utilities are shipped or behave correctly on ABSD.
4. SCP/SFTP needs SSH server and FSD session work in the existing #148
   component, while ordinary SSH byte-stream copying works today. No second
   sshd or shell lane is started here.

Each delivered fix requires pinned installed bytes, a manual, positive and
negative regression cases, actual SSH execution on its candidate image,
and non-Codex review commissioned through the integration steward. A host
build is not an SSH pass. Rollback is the previous image/catalog; this work
changes no persistent format or authority. Existing readers and service
generations are untouched. Practical byte-level build and task tests suffice
for these ordinary utilities; no nontrivial state-transfer claim is made.

## Third tranche source investigation, November 5

The third tranche packages pinned sbase `rmdir` and `paste`. `rmdir` removes
empty directories (including `-p` parents); `paste` combines file columns or
joins lines sequentially. Both use existing adapters, with manuals and host
cases. The bounded SSH observations are recorded below.
`true` and `false` already work in the shell language and need no new binaries.

Other suggested commands remain gaps for concrete reasons: `touch` lacks
working timestamp operations in the current C interface; `ln` needs absent
hard/symbolic links; `env` and `xargs` need process invocation adapters;
`which` needs the unresolved metadata/access adapters; `du` needs directory
metadata and truthful allocation accounting; `kill` reaches a refusing C
adapter. `clear` and an interactive pager need a deliberate terminal profile
and remain outside this small existing-source tranche.

The pinned sbase `expr` source was investigated and dropped: a host reference
build crashes when comparing a calculated result (`expr "(" 2 + 3 ")" = 5`).
The arithmetic result has no string pointer, but the comparison path expects
one. Any future `expr` packaging must fix or replace that source and test
calculated-value comparisons before exposing it. This is an upstream host
finding, not an observed ABSD result.

The third-tranche source `880ed0b4` has since passed 21 operator observations
over SSH: 18 declared utility cases, both exact manuals and directory effects.
The guest shut down normally and all 124 installed buffers read back unchanged.
The complete diagnostic remains failed because its last fixture cleanup used
`rm -rf`, which that native rm did not accept. The steward accepted the bounded
operator evidence for ordinary integration; the failed workflow verdict remains
in `toolbox-53-t3-01a1ac9f-20261105/runtime02/` evidence.

The native rm follow-up adds `-f` and clustered `-rf`/`-fr` support while
preserving every error other than a missing path and preserving mount refusals.
Its real-source host binary tests use the host filesystem and a fixture mount
inventory. Source `a5abe057`, over platform `40f09aee` with kernel `1a44e3c2`,
passed 27 focused SSH observations in `rm-force53-runtime02-01a1ac9f`.
Both flag orders removed populated directories, missing operands were quiet,
read-only and mount refusals still failed, later operands ran after an error,
and the installed manual matched exactly. The guest shut down normally, all
89 installed buffers read back unchanged, and no test fixture remained. This
is focused command evidence, not a full matrix or release qualification.
