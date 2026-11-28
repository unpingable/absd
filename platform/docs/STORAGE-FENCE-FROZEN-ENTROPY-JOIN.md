# Entropy negative-control pin successor

Steward direction 2026-11-15 1500 admits the shared-record repair on 07ebb138.
This candidate successor is submitted with host controls for independent
review; it is not a new acceptance or native result.

`ssh_absd.py`: old blob `c7d5361902ed9bcf68836075ec98765acac7dfb0`, new blob
`a5c0811cb73c6975dc0ca54e28266a06c3a4a3a5`. Both pin inventories name these exact bytes.

The no-RDRAND control requires the complete reconstructed FSD boot-identity
failure record rather than a raw substring. The check's terminal status,
unchanged-device and no-SSH-startup conditions are unchanged. The alternate
sshd entropy-refusal observation remains. The shared joiner has a closed
boot-identity-error grammar and refuses blank or ambiguous continuations.
Unfinished/different records fail closed. Exact-end cuts with only an empty
continuation remain unavailable; a consumer needing that sole reconstruction
is the framing revisit trigger.

The private native-04 serial remains in steward custody. The source fixture
contains only the consumed refusal frame and exact FSD failure fragment/tail,
with the decoded frame asserted to contain only the no_server refusal. No raw
capture, scoped credential, product binary or historical verdict is changed.
