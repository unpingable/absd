# Intel VT-d: closed Q35 software experiment (#117)

This is an opt-in kernel experiment for QEMU Q35 and its EDU device. Ordinary
boots do not enable VT-d. It does not support physical Intel machines or give
ordinary NVMe, AHCI or NIC drivers an Intel containment path.

`make vtd-enforce-iso` builds `build/absd-vtd-enforce.iso`. The sole boot word
is `vtd-enforce-test`; extra options are refused. The test runs before AP
startup, timer setup and ordinary DMA drivers. It requires the detected Q35
host bridge, a recognized KVM/TCG CPUID signature and EDU at `00:05.0`.
Detection is not authentication of the emulator or evidence of a host IOMMU.

The checksummed DMAR must describe one segment-zero remapping unit. EDU must
be covered by include-all or a validated single-hop root-bus endpoint scope.
Other valid root endpoints can be described without receiving any grant. The
Q35 IOAPIC scope conveys no DMA or interrupt grant. Ambiguous units, RMRR,
bridge/multiple-hop scopes and unsupported tables/capabilities are refused.
The implementation derives the IOTLB and primary-fault register locations and
supported widths from the unit, rather than using the research prototype's
fixed register offsets.

All existing PCI bus masters are disabled and read back before publication.
Legacy root/context and 39-bit second-level tables contain one explicit EDU
domain; all other requester entries are absent. EDU can read one source page
and write one destination page. A separate never-granted canary remains
unmapped. Only completed root publication, context/IOTLB invalidation and
translation enable permit creation of the private Intel protection proof.
`dma::arm_vtd_contained` passes that proof through the same Enforced policy,
function-bound Armed token and PCI BME writer used by AMD-Vi. It does not
manufacture an AMD proof, register an AMD domain or upgrade an Assumed VM
path.

The test reads a 64-byte pattern into EDU, writes it to the granted target,
attempts the same write into the canary, and requires an attributable primary
VT-d write-permission fault with an unchanged canary. It then transfers a new
permitted pattern to demonstrate continued endpoint/path operation. EDU RUN
clearing or completion status alone is not proof that a DMA write succeeded.

Four bounded UART checkpoints permit independent QMP inspection. READY waits
for the exact line `vtd-start`; SNAPSHOT after the refused write waits for
`vtd-continue`; WITHDRAWN, after the context is withdrawn and invalidated and
before the EDU's bit is touched, waits for `vtd-withdrawn`; the final
liveness/close checkpoint waits for `vtd-finish`.
Each acknowledgement includes its newline. Wrong input or input loss refuses
the test. Wait bounds are finite poll and raw TSC-cycle limits, not a calibrated
wall-clock guarantee. The observer must independently read the initial RAM,
post-attempt payload/canary and fault/EDU registers, then final RAM. A kernel
PASS line alone cannot establish the effect claim. Codex review r2 (d): the
observer reads BME itself, from the EDU's configuration space through q35's
ECAM window (0xb0000000, checked by the EDU's vendor/device read): off at
READY, on at SNAPSHOT, on at WITHDRAWN with the context entry already zero,
off at the final checkpoint. So the clear's order after the withdrawal is
observed at barrier granularity, not taken from the UART.

The host-only checks are `cargo test --lib`,
`python3 scripts/test-vtd-runtime.py` and
`python3 scripts/test-vtd-observe.py`. The latter exercises real local UNIX
socket transport with a substitution peer; it does not run an emulator.
`python3 scripts/vtd-observe.py --qmp PATH --serial PATH --out NEW_DIRECTORY` consumes
the independently admitted guest's QMP and UART sockets. It never launches
QEMU. Start the guest paused with `-S`, one CPU, 256 MiB RAM, a direct EDU at
`addr=05.0`, and `intel-iommu,intremap=off,caching-mode=on,device-iotlb=off,aw-bits=39`.
Both sockets must be QEMU UNIX servers with `wait=off`. The observer connects
before the first `cont`, captures RAM and native 64-bit EDU register reads at
each checkpoint, and retains its raw QMP/UART transcript and result. The
parent must separately bind the source/image/emulator identities and check
the terminal debug-exit status (3 for kernel success on pinned QEMU 8.2.2).
Host admission and independent review precede guest execution; a socket
fixture pass is not an emulator or physical result.

The EDU's bus mastering is the one stop authority's alone once its context
is published (Codex review r1 #4): the fixture reports its custody to
`contain::stop` (`vtd_hw::custody`, `vtd::fixture_settled`), which gives no
stop while the context is live. So after the refused write the EDU stays
armed (`VTD SNAPSHOT ... bme=on`), idle, on the same live context, and the
liveness transfer runs under that arm with no re-arm. The final path first
withdraws the context and completes translation invalidation, then clears
BME through the authority's token once the EDU's command register shows it
idle (`CLOSE context=withdrawn invalidation=complete bme=off
stop=authority`); the close always asks the authority, also when the bit
already reads clear, and the line prints the bit and the authority's answer
as they were. Codex review r2 (d): a failure after publication takes the
same order: the live context is withdrawn and invalidated first, then the
authority is asked, and `VTD CLOSE path=error context=... invalidation=...
edu=... bme=... stop=...` records what happened, including an invalidation
that was not confirmed (`withdrawn-cache-unconfirmed`, the authority refuses,
the bit stays on). Codex review r3 #3: the `invalidation=` word is what the
unit showed (`busy` when it was busy before the request, `context-granularity`,
`iotlb-granularity`, `translation-state`, or `timeout` only when the bounded
wait ran out), and after an unconfirmed withdrawal the EDU is not read again
(`edu=not-read`): every EDU access goes through the device gate, which refuses
once the withdrawal is unconfirmed. Tables and data remain retained for the whole boot,
also on failure. This blocks new translated accesses; it does not establish
transaction settlement, safe reclamation, reset sanitation, interrupt isolation,
ATS/PASID behavior, physical ordering or safe live replacement. Firmware DMA
before kernel entry is outside this experiment. There is no regrant, successor
state schema, authority transfer or downgrade implementation. A retained proof
is never reused after final withdrawal or failure.

The remaining AMD coupling is explicit: the existing live-domain registries,
operator containment grammar, IVRS scope, physical target identities, AMD proof
APIs, event decoding and command completion stay AMD-specific. This experiment
does not turn them into a generic IOMMU framework.

The first-party table/encoding implementation follows the Intel VT-d
Architecture Specification revision 4.1, D51397-016, sections 8, 9 and 11.
QEMU behavior is consulted as the emulator consumer; no QEMU or Linux
implementation is incorporated. Prior #80 qtest results programmed host-owned
tables without executing ABSD and are research references. The #116 AMD-Vi
two-device result remains bounded to its own backend and evidence. Neither
qualifies a physical Intel machine.
