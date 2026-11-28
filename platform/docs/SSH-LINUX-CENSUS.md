# Linux SSH reference cleanup

The Linux SSH matrix requires the command's live process population to return to the original pre-command baseline. Zombies are dead processes awaiting reaping and are counted separately. This rule does not claim that zombies have been reaped. The independent direct-child reclamation check still includes zombies and children in other sessions, so a direct zombie prevents that check from passing. The ABSD backend and its cleanup predicates are unchanged.

`LinuxTarget.all_images()` uses a checked `ps --sid SID -o pid=,ppid=,pgid=,sid=,stat=` snapshot. The listener must be its own session leader and appear alive. Rows require five fields, valid decimal identities, supported Linux state/flag spelling, the requested SID and unique PIDs. All states other than `Z` count conservatively as live. The direct-child check selects the listener and its direct children with `ps --pid LISTENER --ppid LISTENER`.

Each successful snapshot writes a `LINUX PROCESS SNAPSHOT` line with SID, selection scope, live count, zombie count and PID:PPID,PGID,SID,STAT rows. These lines remain in the matrix log even when the enclosing assertion passes. Nonzero status, stderr, absent ps, its three-second timeout, malformed/empty output, missing listener or lookup failure raises `Indeterminate`; failure to observe never becomes zero. Direct and session snapshots are separate samples, not an atomic process-tree history. No start-time identity or arbitrary lineage guarantee is made. A descendant that deliberately changes SID is outside the session observation; a live orphan remaining in the SID is still counted.

No termination, adoption or reaping implementation changed. The matrix still exercises `/bin/sh -c` and its descendants; replacing the command with `exec sleep` would remove that coverage. Its live baseline/equality checks and direct-child reclamation checks remain separate.

Run the bounded host controls from the platform checkout:

```sh
python3 -B -I scripts/tests/test_ssh_linux_census_v1.py scripts/ssh-matrix.py
```

The owned process fixture reaps a leader, observes its live orphan, then observes the orphan as an adopted zombie before explicitly reaping it. Observer error controls must raise indeterminate. This does not replace the separately admitted full Linux SSH matrix in its actual container/init environment. Historical failures with missing process states remain indeterminate.

The Linux slow-reader witness supports exactly `pipe_write` and
`anon_pipe_write`, with the observed writer in state S and directly parented
by the listener. Read waits, unknown or unavailable wait-channel text and a
vanished process provide no positive proof. Other process-observation read
errors raise `Indeterminate`. State and wait-channel reads are separate
samples; no timeout or output-size increase substitutes for the witness.
Run `python3 -B -I scripts/tests/test_ssh_linux_blocked.py` for the actual-method
vocabulary, missing/error, owned blocked-writer and cleared-state controls.

Before a Linux SSH cell starts its server, `LinuxTarget.calibrate` runs the
actual observation helpers on an owned session leader and a finite pipe writer.
It checks the baseline, live child, write wait, drained zombie, reap and restored
baseline, including direct-child discovery and memory high-water reading. The
fixture drains and reaps its writer and exits before target setup. Calibration
success is apparatus evidence, separate from product checks. A refusal or
malformed observation raises `InvalidCalibration`; the CLI reports
`SSH MATRIX INVALID` and exits 2 without starting the cell. It does not report
that calibration failure as a product FAIL or PASS.

Run `python3 -B -I scripts/tests/test_ssh_linux_calibration.py` on the actual
execution host. It includes known-good observations and forced unknown wait
channel, malformed census, child-discovery and memory controls. Unknown wait
spellings remain unsupported; no timing increase turns them into proof.
