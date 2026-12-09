# Runtime executable-memory launch profile (first stage)

The `runtime` launch profile applies to canonical absolute paths below
`/runtime/`. It contains one field in this stage: `executable_memory = true`.
Programs outside that directory have no profile and request no grant. The
profile name and path selection stay in platform data; the kernel receives only
the explicit process-rights request.

A launcher must already hold the kernel's execute-memory grant. Boot init holds
it, and every later holder must receive it through an explicit spawn request
from a holder. A parent that does not hold it cannot start a child under this
profile. The runtime probes `spawn_construct(0, 0, 0x45584543)` once and
requires `0x455845430001`; an older kernel fails the profile launch with
`ERROR_NOT_IMPLEMENTED` before construction instead of silently dropping the
grant.

Legacy staged spawn carries a no-handle copy record
`[0, RIGHT_EXECUTE_MEMORY, SPAWN_HANDLE_COPY_PROCESS_RIGHTS]`. Accounted
CONSTRUCT sets `SPAWN_CONSTRUCT_EXECUTE_MEMORY` (bit 44) and carries bit 9 in
its fifth request word; without that flag its original 32-byte request is
unchanged. ATTACH never introduces the grant. Ordinary executable image loading is unchanged and needs no grant. A
dynamic loader that maps code into its own running process needs the grant in
this first stage, or its spawner must declare the image at spawn.

The native `/runtime/exec-memory` fixture writes a small function into
anonymous memory, changes it to read-execute, calls it, changes it back, and
repeats. Without the profile, the same fixture first attempts an aligned,
owned one-page RW→RX transition and requires that request's `ERROR_RIGHTS`
refusal; malformed-request results cannot satisfy the no-grant control. Guest
execution requires x86-64 and the M1 step 4
identity-map hardening: the boot identity map must be non-executable outside
kernel text before this interface can land.
