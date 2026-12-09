# Native Alibi and why

`alibi` and its byte-identical `why` alias answer three questions on demand:

| Topic (alias) | Accusation | CLEAR | DEGRADED |
| --- | --- | --- | --- |
| `interface` (`network`) | `selected-interface-unavailable` | Current kernel record: initialized, unquarantined, carrier up | Record reports uninitialized, quarantined, or carrier down |
| `filesystem` (`storage`) | `reported-data-block-exhaustion` | Current FSD SPACE reply: free data blocks > 0 | Reply reports free data blocks = 0 |
| `sshd` | `attributed-sshd-process-unavailable` | Valid started attribution and a fresh exact live PID row | Exact terminal PID row |

Run `alibi`, `why network --json`, `why sshd`, or `alibi check filesystem`; no topic
selects the original interface and filesystem questions. `alibi explain [topic] [--json]`
describes the envelope without collecting sources or issuing a verdict. See
[alibi(1)](../man/alibi.1) and [why(1)](../man/why.1).

CLEAR applies only to the named reported condition. Interface CLEAR does
not establish packet exchange, routing, DNS or SSH reachability. Filesystem
CLEAR does not establish metadata space, writability, successful writes,
device health or durability. The SSH process verdict covers only the PID that
init attributed to the SSH role and a fresh exact-PID process sample; role
attribution is not executable identity. A waiting state is ordinary. A
terminal row is DEGRADED, while an absent PID, missing attribution, malformed
row, refused capacity or incomplete scan is UNKNOWN and never proves sshd
stopped. SSH reachability and causality remain UNKNOWN. Latest generation is
UNKNOWN when retained history is overwritten, dropped, conflicting or changes
between acquisition and the tail recheck. Independent NIC flags remain visible
without becoming an SSH cause.

Missing, denied, unsupported, malformed or stale required evidence is
UNKNOWN. Unknown NIC flags prevent interface CLEAR unless a known positive
already establishes DEGRADED. Boot or clock failure prevents a current verdict.
Individual results remain visible, with aggregate precedence
DEGRADED > UNKNOWN > CLEAR. Health reports and arbitrary stdout/stderr are not
collected; missing logs or `health=None`/`error=None` cannot exonerate anything.
Only init-owned `service.sshd` lifecycle records are used for attribution.

Collection uses inherited Diagnostics READ for NIC, kernel-log lifecycle and
capacity/process observations, plus this process's existing FSD binding for
SPACE, boot identity and ticks. The SSH topic needs no FSD request after
startup. It requests no filesystem mutation, configuration change or device
control, spawns no process, and requests no new grant. A finite retained-ring
snapshot, a full capacity-bounded process scan and a tail recheck stay within
the shared invocation budget. The existing kernel information provider may finish automatic
fault containment of an already observed or disabled NIC fault during an
information query; it does not reset or re-enable the device. This provider
behavior is not Alibi remediation. SPACE
describes the shared pool behind the binding, including live and durable
block references, rather than a per-session quota. The implementation uses
the existing v1 kind-2 NIC record and existing SPACE wire operation. The
strict bounded adapter shares SPACE decoding with legacy callers; legacy
`space()` retains its existing unbounded acceptance contract.

Acquisition shares one 1000-tick budget, with no acquisition retries; writes
and sequenced replies use the existing absolute-deadline FSD transport.
Old sequence replies cannot satisfy the request. Kernel ticks are delivered
timer events (normally about 1 kHz), not a host wall-clock guarantee. Source
windows are reported separately and are not an atomic snapshot. Decision
completion offsets count ticks from invocation start, not Linux MTTI.
A decision beyond the admitted 1000-tick window changes even previously
CLEAR or DEGRADED evidence to UNKNOWN with reason `decision_evidence_stale`;
the measured offset and evidence remain visible. Clock regression or failure
remains the distinct `decision_clock_unavailable` case.

Every result and explanation includes per-question counterevidence; full text/JSON
retain the exact `would_change_verdict` detail: a new valid timely initialized,
unquarantined, carrier-UP record supports interface CLEAR, while a record
reporting unavailable supports DEGRADED. Positive versus zero free blocks
changes the filesystem verdict. Missing, invalid or stale required evidence
returns UNKNOWN. These are falsifiers within the same boot and decision
window, not active probes or remediation instructions.

The runtime checks inherited FSD before main with a separate 60000-tick
deadline. Refusal exits 104 without a receipt; ABI refusal exits 103.
A dead file server may also prevent loading the command. Interface-only
main makes no FSD request. From a functioning shell, `nofs why filesystem
--json` demonstrates missing-binding UNKNOWN after loading. This does not
replace the independent kernel-maintenance fallback.

Default text leads with `Selected NIC: CLEAR`, `Data blocks: UNKNOWN` or
`SSH process: CLEAR`, then the reported flags, free-block counts or attributed
PID/process state, independent NIC context, required-source status and
completeness, decision freshness, limited scope and short counterevidence.
Failed, malformed, partial and stale evidence remains explicit; stale retained
observations are labelled and never presented as current. Boot or clock
unavailability remains visible. No exact ticks, raw evidence JSON or artifact
identifiers appear in the default view.

`--verbose` retains the full original text receipt: exact questions/reasons,
scopes, evidence, boot identity, acquisition/decision ticks, source errors and
counterevidence. `--json` retains the byte-identical machine receipt for the
same inputs, including when combined with `--verbose` (JSON takes precedence).
`explain` still collects no sources and issues no verdict; it retains the full
explanation in either text mode. JSON schema `absd.alibi.v1` includes source status and
completeness, boot ID and acquisition/decision ticks. Exact kernel and
platform revisions remain explicit null/UNKNOWN; externally pin deployed
artifacts. No UTC time is inferred. The receipt is at most 16 KiB and is
never truncated into success. Exit 0 means all selected questions CLEAR,
1 any DEGRADED, 2 UNKNOWN without DEGRADED, 64 usage and 74 output failure.
Successful `explain` exits 0 without a verdict. No receipt, a partial write,
or pre-main refusal is not a diagnostic pass.

This is a first-party implementation of the accepted narrow native pilot
for `coordination issue #78`. It follows the typed facts/pure findings,
least-authority, read-only and required-source UNKNOWN discipline reviewed
at Linux Alibi `fed59147af3589cd75ffc05bdb3b41762f4748d6`. No Linux source
was copied, no dependency was added, and that repository remains independent
and unchanged. Existing pinned `serde_json` handles serialization. There is
no Linux collector port or Linux ReceiptV2 compatibility claim.

Host checks run extracted production kernel NIC serialization functions against
controlled device inputs, the production runtime exchange function and an
in-process FSD `Server::dispatch` against a disposable in-memory disk and host
pipe adapters, pure model controls, command entry/output with source substitutes,
and strict alias/manual composition. SSH controls cover live/terminal/missing
PID rows, slots above 15, forged lifecycle text, incomplete or restarted
lifecycle coverage, capacity refusal, malformed rows and budget expiry. These
checks run no FSD process or kernel scheduler. Run:

```
python3 -B -I scripts/test-alibi.py --host --kernel-source /path/to/paired/kernel
python3 -B -I scripts/test_alibi_packaging.py
python3 -B -I scripts/test-alibi.py --receipt receipt.json
```

Native compilation and host controls do not prove actual guest usability.
After composition, an enrolled local operator and an SSH operator must run
both aliases, inspect exit status, validate saved receipts, and cross-check
quiescent reports with `interfaces` and `df`. Arrange UP/DOWN/UP and zero/free
block boundaries outside the collector in disposable fixtures. Test a
missing binding and an ordered post-startup FSD stall separately from the
pre-main 104 case. These observations are pending, and neither this source
change nor an all-CLEAR receipt completes #78 or qualifies physical hardware.
