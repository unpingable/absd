# Served init headroom source binding

Run `make init-headroom-check` before an external served-image build when
init, its shared user modules or the budget change. For disposable compiler
output, set `INIT_HEADROOM_CHECK_DIR` to the lane's bulk-storage scratch path.
This compiles the real `build.rs` as a host executable and invokes its narrow
`--check-served-init-headroom` mode. It executes the same record parser,
headroom derivation and init-source freshness assertion used by external-build.
It builds no userspace image or kernel and launches no guest.

`make init-headroom-check-host-test` checks that actual validator against a
synthetic source fixture: matching binding succeeds, changed sources refuse
and inconsistent headroom refuses. The fixture is not a runtime measurement.
`make hostile-kill-refusals-host-test` separately checks the test-init probe's
actual kill-argument predicate against the actual ABI decoder, preserving its
valid-mode bad-handle control and rejecting the stale expectation.

The cheap headroom check proves source binding only. The normal external-build
still constructs init and checks that its construction charge fits the measured
admission ownership. Cargo build scripts receive no arguments, so the standalone
check mode cannot skip those ordinary build steps. Do not replace the served
external-build or runtime census with the cheap check.

A stale budget requires a real `e24-init-census` measurement in the declared
minimum environment. Preserve raw admission, peak and retirement records,
source and image identities, feature set, workload and evidence hash. The
development headroom path changes the init image; a fixed-total census is not
automatically evidence for that path. A lab-only bootstrap must be separately
identified and admitted, and never presented as a new measured budget. Update
the canonical record only from accepted measurement evidence; changing its
source hash alone does not repair staleness.
