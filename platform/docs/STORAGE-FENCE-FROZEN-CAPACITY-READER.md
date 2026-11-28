# Shared CAPACITY reader pin successor

Steward direction 2026-11-15 1205 authorizes this successor for independent
delta review with the shared reader/current-boot repair. This is a candidate
pin disposition, not an acceptance record.

`survival-recovery.py`: old blob `39e1e750cb35c568b1e8ac5fa59a449cfd5ea7e9`,
new blob `28861a3312553925358a24fe00a3e2a3a53c5112`.

The driver obtains FSD CAPACITY through the common named-field reader.
`ready()` previously selected the first textual boot match in the boot part;
it now requires the newest valid counter record. An unresolved or malformed
newest record keeps polling and can time out where the old driver passed.
That is a fail-closed change, not a guarantee that all old captures qualify.
The SSH slow-reader's separate coherent-identity view does not alter this
latest-sample readiness policy. No product artifact or historical verdict is
changed by this apparatus pin successor.
