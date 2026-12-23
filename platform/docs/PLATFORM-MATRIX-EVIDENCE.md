# Platform matrix observation and failure evidence

Platform matrix apparatus must preserve its observations before stopping the guest. A failed predicate remains failed even if diagnostic capture is unavailable. Apparatus changes are recorded separately from the candidate kernel and platform product identities; changing an observer alone does not require a product rebuild.

## Native interrupt boundary

The four controlled foreground cancellation callsites (sleep, cat, pipeline, and the second session's sleep) expect exactly `^C\r\n`, bracketed-paste enable, disable, enable, and `absd$ `. This follows the mode 1, 0, 1 sequence exercised through the real Connection dispatcher and TTY producer. The fixture uses the existing Child primitive double and the real shell prompt constant; it does not qualify native scheduling or SSH transport. Prompt editing and recovery retain their separate contracts. The driver rejects arbitrary text and already buffered bytes before or after the boundary. Bytes arriving later remain subject to subsequent assertions; this is not an atomic future-output guarantee.

The existing following checks still establish status 130, command reaping, cat/pipeline cancellation, resumed input and final session exit during a native run. Host PTY replay proves byte-consumer behavior, not native scheduling or command cleanup. See [Linux reference cleanup](SSH-LINUX-CENSUS.md) for its distinct host-process observation rule.

## Journal receipts

`OperatorMatrix.sshd_journal` retains each completed existing `logs --volatile -u sshd --export` response under its work directory's `sshd-journal-observations/observation-*/`. Each exclusive private directory has exact `stdout.bin`, `stderr.bin` and `result.txt` written last, including command, timeout, timestamp, return status and lengths. These are existing observations; no extra polling request is added. Capture precedes parsing and preserves malformed or nonzero responses too. Capture errors are separate diagnostics and do not replace the original interpretation.

The shared matrix check, inherited by operator and C-kit, attempts one additional journal request only after a failed predicate and before raising that original failure. Passing checks issue no diagnostic requests. If setup and the guest are available, the existing client gets a five-second request. `failure-journal/observation-*/result.json` records the original check, attempted flag, return status, reason and exact stream lengths; raw stream files retain the response. Missing setup, stopped guest, command refusal, request exception or timeout is explicitly unavailable; timeout partial bytes are retained. Linux is explicitly not applicable. A successful command means its response was captured, not that its contents prove any product claim.

Both paths use exclusive directories and never overwrite earlier observations. Receipt files written last indicate completed writes, not fsync durability. Partial directories or failed capture remain partial; abrupt supervisor/producer loss can prevent the hook. Per-observation volatile exports are bounded by their producer, but total bytes need prospective campaign storage admission. The later hook cannot recover records already expired from the volatile ring, replace earlier snapshots or reconstruct a lost native outcome.

## Failed work custody

The steward's reviewed deck-template patch retains failed platform work under `$S/failed-platform/<cell>/`, including its existing serials and these journal receipts. Source status is recorded immediately; missing paths are explicit. Retention refuses duplicate destinations and cross-filesystem moves rather than silently copying large images. Successful temporary cleanup remains separate. The template stays under steward custody and is applied only after apparatus review.

Raw work directories and images can contain scoped test keys. Keep them in private campaign custody with a named steward, purpose, replay dependency and retirement condition. Do not include raw work, private keys or images in review/public packets. Preserve them through a verified private fetch and evidence reconciliation; follow the campaign identity lifecycle before retiring keys. Budget retained bytes and the next cell against each filesystem's reserve. Never trim failed evidence to make room for a rerun.

Focused checks run without a guest:

```sh
python3 -B -I scripts/tests/test_ssh_interrupt_handshake.py
python3 -B -I scripts/tests/test_ssh_linux_blocked.py
python3 -B -I scripts/tests/test_operator_journal_capture.py
python3 -B -I scripts/tests/test_matrix_failure_journal.py
```

The interrupt control makes a private source copy, inserts only its Rust fixture into the existing test module, and runs the real dispatcher/TTY producer with Cargo 1.95.0 offline. It needs staged SSH dependencies and the host toolchain. `ABSD_INTERRUPT_TRACE_WORK` selects an exclusive retained evidence directory; `ABSD_INTERRUPT_TRACE_TARGET` selects a reusable build directory. Otherwise evidence is temporary and the build cache is under `target/ssh-interrupt-trace-host`. Source and fixture hashes accompany the four emitted traces.

These and the Linux census controls run from `scripts/check-all.sh`. A repaired apparatus needs its own review/freeze before the steward's fresh operator, ABSD SSH, C-kit and Linux SSH cells. New evidence does not change historical failures.


## Native SSH prompt and image sizing

The two prompt-cancellation steps in `check_session_control` consume the
mode-0 drain (`ESC[?2004l`) after `^C` and before the regenerated prompt,
matching `pty_shell_steps`. The real-PTY host control reads the session
control call arguments from the driver and refuses missing prompts, missing
drains and extra output. It does not qualify a guest or native scheduling.

The SSH image floor is 24 MiB. Native-01's wrapper footprint occupied 1,238
filesystem data blocks including its 303,776-byte backpressure witness. The
actual transfer payload is 3 MiB plus 12,345 bytes, or 772 blocks, and the old
16 MiB image left exactly 772 blocks before log growth. The host sizing
control uses the real importer planner and filesystem geometry and reaches
the actual transfer allocation to check this footprint leaves more than the
payload plus 256 blocks (1 MiB) of log headroom. Larger installations still
use the import planner's fitted size. This control covers the observed
footprint; fresh native observations belong to the steward's SSH rerun.


## FSD boot identity during a partial sample

The slow-reader's `current_boot()` uses the shared CAPACITY reader's
`boot_identity()` view. Every newline-terminated complete CAPACITY record in
the current serial must validate and name the same boot. A uniquely rejoined
record counts as complete. No complete record, a malformed complete identity
or conflicting complete identities makes the observation Unwitnessed. Unknown
named fields remain accepted. An in-flight fragment, including a final line
not yet terminated, does not establish a new boot.

This identity view is distinct from `latest()` for counters: the latter still
refuses the newest unresolved or malformed sample rather than falling back.
The slow-reader retains its existing process/launch identity checks and calls
the identity view repeatedly during `live()`. Host controls exercise that
actual path with the real local Rust witness, including a trailing fragment
and a later complete contradictory boot. They do not claim a native run or
safe service generation replacement. The replay fixture contains only the
last complete CAPACITY payload and final fragment from native-02; the raw
private serial and scoped credentials remain in steward custody.


The native target writes one serial file per boot. `current_boot()` assumes
that boundary; two complete boot identities in a concatenated log or a
same-file guest-internal reset produce Indeterminate instead of selecting
the newest one. No automatic multi-boot history selection is claimed.

Residual: if a source record is cut exactly at its end and its only
continuation is an empty line, the joiner refuses that reconstruction. It
remains unavailable until a later complete record arrives. If it is the only
record of a boot, boot identity is Unwitnessed. Revisit the boundary/framing
choice when an admitted consumer needs that sole record; do not silently
restore blank continuations, which can truncate counters.


## Entropy refusal observation

FSD obtains the boot identity before arming the write guard or consuming a
resume record. If RDRAND is unavailable or fails, check the CPU or VM
configuration before retrying. No new identity is synthesized.

The no-RDRAND negative control reads `FSD FAILED boot identity: -38` as an
exact complete record through `console_join`, including a uniquely rejoined
fragment. Its separate captured `FSD PROTOCOL REFUSED reason=no_server`
observation, terminal status, absence of SSH startup and unchanged-device
conditions remain required. A missing, different, ambiguous or unfinished
FSD failure record does not satisfy that branch. The existing direct sshd
entropy-refusal branch remains available.

Only boot-identity failure lines with a signed decimal code have a join
grammar; this is not general free-text error reconstruction. Blank lines are
not continuations. An exact-end cut with only an empty continuation remains
unavailable, including when it is the sole failure record. A consumer needing
that reconstruction is the trigger to revisit framing; the predicate stays
fail-closed. Host controls call the actual negative-control method on the
native-04 replay with its QEMU/build boundary substituted. No guest result
follows from these host controls. The retained fixture contains only the
consumed refusal frame and the FSD failure fragment/tail, not the private raw
serial or scoped credentials.
## Independent check groups

The SSH and operator matrices declare ordered groups of calls and their
prerequisites in their own `run` methods. A failed check ends that group;
later groups run when their declared prerequisites passed. A dependent group
is BLOCKED and names the root failed check, including through a chain of
prerequisites. Existing checks and final failure status are preserved. Group
success never converts an earlier product failure into a passing matrix.
Calibration still precedes the Linux SSH cell and reports INVALID separately.
Reclaim's delta census requires every prior session-producing group to pass;
slow-reader inherits that requirement. Host-key persistence also requires the
later slow-reader and listener observations. This avoids accepting leftovers
from a failed earlier session as a new baseline. The listener-survival marker
requires reclaim and slow-reader as well as the listener controls.

SSH/SFTP/SCP/key-scan subprocess deadlines are endpoint group failures. Socket
deadlines and refusals are group failures only inside explicit target socket
observations. Local build/key-tool deadlines and unscoped apparatus exceptions
remain INVALID and stop execution. Calibration's owned leader is killed and
reaped if its cleanup acknowledgement exceeds its deadline; calibration stays
INVALID when that happens.
Unexpected apparatus exceptions stop execution with an INVALID marker; earlier
product failures stay in the evidence.

Each terminal group record is `CHECK GROUP ` followed by a JSON object with
`v: 1`, `scope`, `name`, `outcome` (PASS, FAIL or BLOCKED), and `checks` (the names
actually observed in this occurrence, not a static coverage manifest). FAIL
and BLOCKED include `failed_group` and the exact root `blocker` check;
BLOCKED also names its immediate `prerequisite`. Scope separates the Linux and
ABSD halves that share a wrapper log, and the operator matrix. Additional fields
are allowed.
The actual SSH/operator host fault fixtures supply shared producer vectors
for the steward's deck reader. No product command output format changes.

BLOCKED stays visible and is never PASS. A known-failure row cannot match a
BLOCKED group by its own name. Only the named root check may carry an
unexpired exception, with real FAIL evidence in this same cell; unknown,
absent or expired roots block landing. Existing unmapped historical check
sites retain their NOT_RUN handling. INVALID remains unwaivable.

Run the host controls without a server or guest:

```sh
python3 -B -I scripts/tests/test_matrix_check_groups.py
```

They exercise the real run entrypoints with transport boundaries substituted:
an early SSH handshake failure still reaches all reconnect checks; an operator
transfer failure still reaches clock and reboot checks. Dependent groups name
the failed check as BLOCKED. Owned-client failure controls verify cleanup
before continuation. This proves bounded harness eligibility and reporting,
not native scheduler, endpoint, transport or arbitrary product-state isolation.
