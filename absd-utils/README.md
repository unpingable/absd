# absd-utils

ABSD-native operator and developer utilities. This repository owns command
models, rendering, validation, and operator references; the kernel and
platform own their provider and enforcement semantics. Native acceptance
requires an ordinary ABSD shell on a pinned accepted kernel/platform pair,
not only host fixtures.

The first utility is [authpath](man/authpath.1), which reports observed
authority edges.
Its first landing is level 2 for real shell-child pipe/handle operations;
`authpath check` is only a Diagnostics validation fixture, not feature
completion.

The second utility is [owe](man/owe.1).
Its first landing is level 2: `/bin/owe logd` reports sampled collector-generation
journal durability obligations, not the broader destination of obligation
diagnostics. Settlement is a component-reported FSD sync outcome at a historical
sample, never an independent device-effect witness or current-liveness claim.

Run the pure command-model tests without building ABSD:

```sh
cargo test --offline
```
