# getrandom RDRAND mechanism

Source: crates.io getrandom 0.4.3, archive SHA-256
`300e883d756b2e4ec94e02791f39b04b522276138852cfc41d9fb7e904106099`.
Upstream: https://github.com/rust-random/getrandom/tree/v0.4.3
Terms and notices: LICENSE-MIT and LICENSE-APACHE, retained verbatim.

`backends/rdrand.rs` is upstream `src/backends/rdrand.rs` with only
`crate` paths changed to `super` and the cfg_if architecture selection expanded
into equivalent cfg attributes. `utils/lazy_bool.rs` is byte-identical.
No instruction, support check, retry, self-test, cache, or fill algorithm changes.
The runtime supplies the two upstream error constants through a local error
representation and copies the slice_as_uninit and truncate helpers. The
runtime's empty-buffer guard matches upstream fill's behavior. The adapter
is fallible; std alone terminates the caller on failure.

Source reuse avoids adding a registry version to consumer closures whose
upstream lock pins are deliberately preserved. Existing TLS/SSH getrandom
callers and their error policies are unchanged. This is not a generic entropy
service. Broader source policy remains absd-coord #194.

`scripts/test-std-random.py` checks source correspondence against the archive
before substituting a CPU facade in a disposable test copy. The production
source has no deterministic fault controls. It preserves the per-word limit
of ten attempts and the initial eight-word self-test. CPUID/success do not
establish entropy quality. Host injected abort tests do not prove native
process containment; native observations must be reported separately.
