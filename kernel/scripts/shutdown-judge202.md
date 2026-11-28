# Offline shutdown judge revision (#202 / #210)

Consumer and owner: the integrating #202 button and SSH case-directory consumer,
under parent Sol01a1d571 and steward2110 (capture delta to steward2055 revision). Both triggers share the existing shutdown
lifecycle. This is apparatus, not a new platform or native acceptance result.

Run `python3 -I scripts/judge202.py CASE_DIR` and
`python3 -I scripts/test_judge202.py`. The optional `JUDGE202` environment variable
selects a judge subprocess for negative controls. No Makefile/product-path change
is required for this separate handoff.

The directory layout and clean journal, finalization and durable reboot checks
are unchanged from the historical judge. New evidence must explicitly record
`"profile": "local-console"` or `"profile": "headless"` in run.json. Missing or
unknown profiles are unusable input (exit 2). The historical case202.py collector
does not set this field: its next integrating revision must record the actual
build profile. Never edit retained historical run.json or historical verdicts.

Local-console routine request and success records must appear exactly once in
the persisted journal, with the original order, boot binding, source and sshd
cross-checks. Routine serial absence is valid and reported as
`SERIAL: JOURNAL-ONLY local-console`; observed counts remain visible. Headless
requires the original serial diagnostics exactly once (`SERIAL: PASS|FAIL`).
The original clean OUTCOME still requires JOURNAL, END and DURABLE. Exit 0 now
requires that clean outcome and the selected delivery policy; exit 1 means a
failed judgment. Historical exit 10 is not reused.

For a timeout fixture record `"shutdown_outcome": "unclean-timeout"` in run.json.
This additionally requires exactly one raw serial line:
`ACPI POWER BUTTON outcome=unclean reason=lifecycle-timeout fallback=stop`.
Worker hex framing is not raw emergency presentation. `EMERGENCY: PASS` establishes
only cause visibility, never clean shutdown: with usable completed capture, a
declared timeout always fails END and OUTCOME and exits 1. Missing, wrong or duplicate causes report EMERGENCY FAIL.
The default shutdown_outcome is clean; unknown values are unusable input. An
undeclared timeout marker still fails the preserved distress scan.

Origin: first-party judge202.py and test_judge202.py from the read-only historical
202-journal-oracle-20261110 lane. Their original hashes and this revision's evidence
are retained in the assigned shutdown-judge-210-20261114 lane. The original judge,
tests, contracts and historical outputs remain unchanged. Optional REAL202 tests
operate only on temporary copies; host synthetic tests do not establish native
behavior, headless runtime delivery, timeout runtime behavior or repeated presses.

Capture precondition (steward2150): invoke only after the collector has exited and
CASE_DIR is frozen. Existing case202.py extract() runs after q.wait/cleanup, reads
one filesystem tree, writes observed present files, then publishes
boot1.extract.tsv / boot2.extract.tsv. Each TSV must contain all seven FILES rows
once, with the exact existing name/path and a decimal byte count or ABSENT.
Both inventories and run.json boot1_qemu/boot2_qemu terminal values are required
before payload acquisition. run.json alone is incremental, including saves in
finally on failure; neither it nor driver-end certifies completed extraction.

The judge reads run.json and both TSVs once, validates their complete inventories,
then reads both serial files and each named extracted file once. It judges only
these byte snapshots. A numeric row requires present bytes of that length;
ABSENT requires no captured file. Missing/partial/failed inventory, unreadable
inputs, missing serial capture or an inventory/snapshot mismatch reports
INDETERMINATE CAPTURE and exits 2 without a product verdict. A present empty
serial capture or truthfully captured absent product file remains subject to
unchanged J/E/D predicates (e.g. absent canary is DURABLE FAIL, exit 1).
Recorded nonzero/timeout QEMU status with complete extraction remains a product
END failure, not missing collection. There is no retry or metadata generation.

These existing manifests have no boot hashes/content hashes or atomic seal.
They bind the requested case directory's boot1/boot2 extraction inventories;
J/E/D retain their independent boot-id binding from finalizers/journal records.
They do not authenticate arbitrary producer claims, establish collector exit,
or detect same-size replacement. The frozen/exited precondition is a documented
caller contract, explicitly accepted by steward2150, not enforced by new host
machinery. A manifest's absence never means a product path was observed absent.
No driver-log/status protocol or LOGD PROJECTED dependency is introduced.

The sole added marker rule is exact journal source `serial-tx` with
`serial transmit loss bytes=N`, N>0, in either boot's current journal. END and
DURABLE require serial on both profiles, independently of routine local-console
routing. Known loss can leave those obligations unobservable; the disposition is
INDETERMINATE/exit 2, never PASS. Zero is not loss. This is an evidence limitation,
not a product clean-storage failure or a general guarantee of lossless diagnostics.
The inherited DISTRESS inventory's K e840ac7/P1ee8afef comment is historical:
a bounded K294/P08 sweep found its producers still present, but exhaustive latest
marker/delivery coverage is not established. No other marker inventory expands.

Test producers explicitly call publish_capture after creating/editing their own
fixture bytes and before invocation. Capture-negative tests corrupt that already
published fixture and invoke directly, without healing. run_judge/assertStatus/
fails/check never publish. REAL202 baseline copies preserve original TSVs and
add only an explicit profile to their owned run.json copy; product mutations on
owned copies explicitly publish truthful new fixture inventories. Those are
policy reevaluations, not republication of original native metadata or verdicts.
Original collector/evidence remain read only.
