# Init mode and caller map: #185 extraction slices

Current test-init identity is `ABSD_INIT_SCENARIO_TEST_V7`, admitting modes
2, 10, 11, 12, 13, 14, 16 and 17 only. Earlier slice sections below describe their
own predecessors and identities; V6 and older test-init artifacts now refuse.
The kernel also carries `ABSD_TEST_SCENARIOS_V7` in its allocated read-only
`.absd_test_scenarios` section only with the `test-init` feature. Optional SSH
supervision carries `ABSD_SSH_TRANSPORT_V1` in `.absd_ssh_profile` only when a
transport is selected. These linked sections identify the artifacts; output
strings and embedded operator documentation do not.

Historical first-slice map at kernel ac565a5935ddcde5fd1a46d597f494efe29e9b6d, platform 9a8237a6154b8e6935e2edd0c252634b3294221e. The x86 kernel build.rs invokes scripts/build-user.sh; src/user_program.rs slot 0 embeds init. src/main.rs selects the argument and scheduler validation mode. At that predecessor, every row below entered user/src/bin/init.rs::main; child images remain separate processes. ARM has its separate build path.

| Mode | Classification | Actual init path and existing caller |
| --- | --- | --- |
| suite (0, default) | Test scenarios | run, verify_machine_right; make smoke, whole-ram and capacity oracles |
| shell (1, including step 1) | Production interactive boot / diagnostic input variant | bootstrap_child[_arg]; shell-test, USB console callers |
| fuzz (2) | Test scenario | bootstrap_child(FUZZ); fuzz-test |
| external (3), external-live (4) | Workload boot / diagnostic streaming | topology_reservation, run_external; external-test, external-live-test, external-input-close-test |
| block-probe (5) | Diagnostic | run_durable(BLOCK_PROBE); block-probe-test |
| durable (6) | Production boot and restart | run_durable(EXTERNAL_WORKLOAD); durable-iso, durable-reader-test |
| net-probe (7) | Diagnostic / injected fault variants | run_net_probe; net tests and SMP regression callers |
| durable-fsd (8), served-fsd (9) | Production service boot, supervision and recovery | run_durable_fsd; served matrix, broker, storage and ordinary operator boots |
| hostile (10) | Test scenario | run_hostile; hostile-test |
| rt-test (11), rt-class (12) | Experimental test scenarios | run_rt_test/run_rt_class; rt-test, rt-class-test, smp-user-regression.sh |
| smp-lifecycle (13), smp-created-stop (14) | Kernel fixture scenarios | run_smp_lifecycle / spawn(SLEEPER); SMP lifecycle runners |
| served-fsd-exit-test (15), served-fsd-hang-test (18) | Fixtures through production supervisor | run_durable_fsd with FsdFixture; served fault/liveness runners |
| machine-recover-test (16) | Test scenario | run_machine_recover_test; machine-recover-test |
| fpu-test (17) | Test scenario, selected first extraction | run_fpu_test -> FPU_MXCSR roles 0..5; fpu-test and fpu-mutants |
| 0x50434d..0x504351, native-pcm-experiment | Experimental fixtures | pcm_tone entry points; PCM experiment runners |
| 0x4d57, mwm-experiment | Experimental coordinator | mwm_coordinator::run; MWM callers; preserved for keyboard lane |

Required production checks remain in their mechanisms: startup argument bounds, handle close/refusal, enrollment admission, FSD channel/resource bounds, grant construction, service deadlines, shutdown/finalize, recovery and generation limits. Assertions about test outcomes and stress capacities are test code, not substitutes for those checks. No authority construction, bootstrap, supervision or teardown state machine is copied by this first family.

FPU uses the real absd_user spawn_with, wait, kill, sleep wrappers and kernel context-switch/teardown implementation. The child fpu_mxcsr is the workload, not a mock. check-fpu.py requires isolation, #XM and fresh-state witnesses; fpu-mutants deliberately skips restore or dirties a fresh FPU image. Retain both witnesses and their exact verdicts. Native reruns belong to the steward; this lane is host-only.

Boundary: first-family isolation, not completed removal of all test scenarios. Remaining rows stay in production init until later #185 slices. Kernel-private test hooks remain #188. Stable program numbers stay unchanged; removed fixture catalog entry must refuse spawning, never silently substitute another program.

Seams noticed: fixed-index catalog currently requires every slot to contain an ELF, even for optional test workloads; represent the extracted fixture as absent without renumbering supported identities. Portable init override must also respect profile selection.

SMP is not first because its lifecycle scenario requires kernel AP dispatch/fixtures; that boundary belongs with #188. Steward confirmed FPU and the bounded claim in outbox/20261106T0857Z-steward-185-first-family-ok.md.

## First-family build and operator contract

Normal `make build` keeps the production init and leaves catalog slot 42 (FPU_MXCSR) empty. Spawning that absent image is refused by the existing ELF validation; slots are not renumbered and no substitute program is installed. The production init has no FPU dispatcher or FPU assertions. Kernel boot selection and init itself refuse the wrong selected mode.

`make fpu-build` builds `build/fpu/target/debug/absd-kernel` with the explicit `test-init` feature. `make fpu-test` and `make fpu-mutants` use that profile and preserve `scripts/check-fpu.py` and both original kernel mutations. test_init accepts only mode 17 and uses the real spawn/wait/kill/sleep wrappers. The child fixture is `user/src/test_init/fpu_mxcsr.rs`, built only with the same explicit feature. No init bootstrap, supervisor, grants or teardown is copied. The small `expect_exit` helper is a test assertion.

The linker retains one allocated read-only `.absd_init_profile` identity in each init/fixture. The builder checks it with binutils before embedding. Ordinary, test and existing portability override identities are distinct; a test artifact cannot pass through the portability override. `test-init` on ARM is refused before its build-script early return. This is build-selection and accidental-composition protection, not authenticity of arbitrary modified binaries.

`make init-profile-test` is an explicit target, also covered by the derived kernel host inventory through `scripts/test-init-cache-isolation.py`. It stays outside routine `make check` because it performs three full kernel builds. It builds ordinary/test/ordinary in one Cargo target, verifies the actual linked contents, rejects a test-init supplied through the ordinary override, requires clean recovery, and compares the first and last ordinary kernel hashes. It also deliberately combines production/test identities in a real linked ELF and requires rejection. The smaller `scripts/test-init-profile.py` and `scripts/test-init-build-profile.py` exercise wrong identities, missing fixtures and unsupported architecture independently. Existing normal init boot/supervision checks remain required; a test-init FPU pass does not replace them.

Measured first slice at ac565a59: production init 6306→6259 lines; embedded init ELF 226496→222544 bytes (3952 fewer). `size` text 176481→175233, data 17792 unchanged, bss 746 unchanged. The predecessor's 20280-byte FPU child ELF is absent from the ordinary catalog. Test-init is 20160 bytes and its marked child 20440 bytes. These are measured artifact sizes, not a claim of execution-byte equivalence, memory latency or physical timing. The extra bytes in the marked child are identity metadata; the workload source is moved unchanged apart from that marker.

The finite profile/mode selection is covered by the actual build-script, mode-function and linked-artifact tests; no separate formal model is needed. No live replacement state schema, authority grant or recovery policy changes. Steward owns native FPU positive/mutant observations and actual production boot acceptance.

## Second family: RT scenarios (2026-11-07)

On predecessor ef124341, modes 11/12 and RT_PROBE slot 41 still lived in
production init/catalog. This slice moves run_rt_test and run_rt_class into
user/src/test_init/rt.rs and rt_probe into that directory. The same real syscall
wrappers and kernel RT implementation remain; no bootstrap, grants, scheduler,
ABI numbers or supervisor is copied or changed. The FPU kernel residues and
other legacy scenarios remain outside this slice.

The explicit test-init feature now admits modes 11, 12 and 17. Production
refuses all three; slots 41 and 42 are empty ordinarily. Test init carries
ABSD_INIT_SCENARIO_TEST_V2, FPU retains ABSD_FPU_FIXTURE_V1, and RT carries
ABSD_RT_FIXTURE_V1. The old FPU-only init identity is refused by current readers.
Ordinary and portability identities remain unchanged. No consumer compatibility
claim is made for old private test artifacts.

make fpu-build remains the shared explicit test-profile build; make rt-iso and
make rt-class-iso use its build/fpu/target/debug/absd-kernel as well as the FPU
targets. The directory name is retained to avoid changing established FPU
callers. RT verdict scripts and scenario ordering are unchanged.

scripts/smp-user-regression.sh validates the supplied linked kernel profile
before QEMU: rt-test/rt-class require test-init, all other modes require actual
production init. scripts/smp-user-campaign.sh now requires a fourth argument,
the separately built test-init kernel, for the two RT cases; its first kernel
still runs production/SMP cases. Build both with the required SMP feature when
running that matrix. The composition guard checks linked identity presence and
absence, not authenticity of arbitrary modified binaries. It never substitutes
one profile for another or infers the intended profile from stale files.

The extended cache/artifact test checks both fixture ELFs and RT verdict data
are absent in production and present in test, rejects wrong/missing/swapped or
contaminated identities, and verifies production/test/production recovery.
Actual ordinary kernel/served and RT/FPU native checks remain steward-owned;
this document makes no new physical timing or execution-byte equivalence claim.

Measured with the pinned Rust 1.98.0 toolchain against ef124341: production init
ELF 228544→228376 bytes; text 179689→177073, data 18616 and bss 201 unchanged.
The production kernel ELF is 15087512→15079192 bytes; catalog-export byte sum
1121560→1111616 (counts exported inputs, not unique physical pages). The RT
fixture is absent from the production exports/catalog and present in the test
kernel. Both RT scenario functions are exact moves, and the child workload is
unchanged except its identity marker. ABI constants, RT scheduler mechanisms,
and production grant/lifecycle bodies are unchanged. These measurements do not
claim runtime latency, peak memory, or physical timing equivalence.

## Third-family extraction: resource/lifecycle negative tests

On predecessor `5dca7535087266dd25cecbbf181eabc5d9446e31`, mode 10 and
HOSTILE_PROBE slot 40 remained in production. The complete scenario now lives
in `user/src/test_init/hostile.rs`, its child in
`user/src/test_init/hostile_probe.rs`. Case tables, thresholds, wait outcomes,
reclaim observations and serial protocol retain their meanings. The shared
`user/src/init_assertions.rs` retains the same blocked-child predicate and
500-tick deadline for both init binaries; no supervisor policy is duplicated.

The current artifact identity and admitted modes are defined at the top of
this document. This third slice introduced the dedicated child identity
`ABSD_HOSTILE_FIXTURE_V1`; FPU and RT fixture identities are unchanged.
All three fixtures are required in the explicit profile and their stable
catalog slots (40, 41, 42) are empty in ordinary builds. Shared ordinary
witness programs remain available. Kernel-private verdicts and hooks are
still #188-owned; their retained strings are not userspace extraction failures.

Run `make hostile-test` for the complete native resource/lifecycle battery.
It selects the existing explicit test output and refuses a wrong linked
profile before QEMU. The steward kernel-suite template must retain this exact
invocation when landing the slice. `make fpu-test`, `make fpu-mutants`,
`make rt-test` and `make rt-class-test` continue using the same explicit profile.
The capacity host test reads the moved fixture implementation directly.
Actual linked-artifact checks cover absence/presence of all three fixtures,
production/test/production cache recovery and deliberate contamination refusal.
Source and artifact size changes do not establish runtime timing or memory
performance equivalence. Native acceptance remains separately recorded.

## Fourth family: SMP lifecycle scenario pair

Modes 13 (`smp-lifecycle`) and 14 (`smp-created-stop`) now dispatch through
`user/src/test_init/smp.rs` in the existing explicit test-init binary. The
four lifecycle phases retain their original spawn/kill/wait ordering, child
arguments, killed outcomes and records. The Created-stop scenario retains its
spawn and refusal if control returns. Both already close the startup machine
handle; no production bootstrap, supervisor, grants or teardown is copied.
SLEEPER remains shared and available at its existing index; all 45 catalog
identities and the syscall ABI are unchanged. Kernel-private SMP hooks,
AP lifecycle mechanisms and verdicts remain #188 work.

This fourth slice introduced V4; the current writer/reader contract is defined
at the top of this document. Production init no longer dispatches either scenario. The kernel
recognizes a selected production option only to refuse before installing the
SMP fixture. Existing kernel-only-AP checks and test option precedence remain.
Ordinary service boot still uses actual production init.

`smp-user-controls.sh PROTOTYPE PRODUCTION OUT TEST_KERNEL` and
`smp-preempt-controls.sh PROTOTYPE PRODUCTION OUT TEST_KERNEL` require an
explicit fourth argument built with `test-init`. Lifecycle/Created-stop use
that kernel; ordinary/kernel-only/build-gate/guards use PRODUCTION, and the
existing prototype refusal cases keep PROTOTYPE. Composition is checked
before output creation, ISO work or KVM. Build the companion with the same
relevant SMP features as the prototype when those features are needed; the
existing `make fpu-build` remains the base explicit test-profile build.

Real linked checks retain all three existing child fixtures and verify both
userspace SMP scenario signatures absent from production and present in test.
Loaded contamination and missing-family controls refuse; debug-only text
is not runtime evidence. The caller routing test substitutes guest/ISO work
and the KVM device probe offline, so it is a dispatch observation only.
Production/test/production cache recovery and wrong override refusal remain
required. Exact moves, size observations and host tests do not establish
native SMP positives, boot refusal or ordinary served behavior; those remain
steward-owned, as do any timing, live-replacement or latest acceptance claims.

## Fifth family: dedicated machine-recovery scenario

Mode 16 (`machine-recover-test`) runs `user/src/test_init/machine.rs` in the
explicit test-init. Only this extracted mode retains its existing startup
machine handle. The routine receives that same value explicitly instead of
through ordinary init's global MACHINE slot; it retains no global alias.
It refuses zero, duplicates only the recover right, closes the full parent
handle, passes the recover-only copy to MACHINE_PROBE, and waits. The stale
parent value remains only the child's non-authority argument. Returning is
still a failure. Duplicate, close and spawn failures still end init, with the
same teardown behavior and error messages. Every other test mode continues
to close its startup machine handle immediately.

Enrollment builds still refuse this non-durable mode before duplicate or
spawn. The existing first durable-mode predicate is shared through
`init_profile::enrollment_mode_accepts`; production's other enrollment
NIC/broker/reader/server/input checks stay in their owning function. No
bootstrap, supervisor, grant mechanism or recovery state machine is copied.
MACHINE_PROBE also serves ordinary machine-right negative controls and stays
shared at its existing index. All 45 program IDs, machine rights, kernel
construction/enforcement/reset behavior and syscall ABI remain unchanged.
The ordinary suite's `verify_machine_right` remains production.

`make machine-recover-test` now selects the existing explicit fpu-build
output. Its ISO recipe checks the linked test profile before creating the ISO
or reaching QEMU; the actual child/reset/census/absence/exit oracle is unchanged.
The existing final kernel profile check refuses a selected production mode16
before scheduler/process construction. The fifth slice introduced V5; the current writer/reader contract is defined
at the top of this document. Current readers refuse earlier identities; production and dedicated child identities stay unchanged.

Both dedicated machine-scenario signatures must be absent from loaded ordinary
artifacts and present in test artifacts. Real contamination and same-length
missing-signature controls refuse; these disposable inputs are never booted.
Debug-only text does not establish runtime presence. Real cache recovery,
wrong-override refusal and all earlier-family controls remain. Exact syscall
order comparisons and host/artifact checks support this finite source claim;
actual native reset, wrong-production boot refusal and ordinary suite/served
behavior remain steward-owned. No cross-generation state transfer, rollback,
new authority, runtime-equivalence, whole-issue or release claim follows.

## Kernel residue ownership: #188 slice 2

The existing `test-init` profile also owns the RT scenario's kernel-only
configuration and pending cohort table, the `RtTest`/`RtClass` boot variants,
and the resource/lifecycle battery's `Hostile` variant and terminal verdict.
Ordinary production explicitly refuses `rt-test`, `rt-class` and `hostile`
selections before scenario dispatch; it never silently selects the normal suite.
The existing final init-profile admission remains mandatory.

`src/sched_rt_fixture.rs` holds only fixture configuration, pending slot/PID
lookup, cohort publication and pending-child retirement. The ordinary RT
scheduler, class state transitions, budget/priority rules, wait/wake/teardown
invariants and shared trace remain in `src/sched_rt.rs`. The fixture-arm call
still occurs after the parent sleep is committed. No production setup or
runtime state machine is copied. The resource/lifecycle terminal verdict moves
unchanged to `src/suite_hostile.rs`; shared reclamation and fault/refusal checks
remain enabled. Test-mode counters and serial verdicts keep their meanings.

Production catalog slots 40 (`HOSTILE_PROBE`) and 41 (`RT_PROBE`) are empty,
explicitly unavailable `reserved` entries, matching the existing FPU slot 42.
The test profile retains their original names and ELFs. All 45 numeric ABI IDs
remain fixed, including `SMP_USER` 43 and `LOGD` 44; historical ABI name tables
remain unchanged. Existing empty-image validation refuses spawning a reserved
entry, rather than substituting another program.

The existing binutils-based kernel checker rejects loaded RT fixture assertion
strings and resource/lifecycle verdicts in production and requires them in the
test artifact. Debug-only text is not loaded code. Real-artifact contamination
and production/test/production cache controls cover all three extracted
families. These are composition checks, not proof of arbitrary machine-code
absence, runtime reachability or publisher identity. No init identity revision,
new feature, ABI or supported diagnostic is introduced.

Use the existing `make rt-iso`, `make rt-class-iso` and `make hostile-iso`
recipes for the explicit test artifact; ordinary `make build` remains the
production artifact. Host checks do not replace observing the named test cases,
production refusal and normal operator startup/shutdown on the exact pair.
Those native observations and integration remain separately steward-owned.

## Sixth-family extraction: Fuzz

From reconciled predecessor `6fb8e372edf3e2aab72eb425b8ad0d55880506e4`,
mode 2 and child FUZZ move to explicit `test-init`. Production slot 18 is
reserved and empty, refused by the existing ELF loader; all 45 IDs and all
20 `FUZZ_LEGACY_PROGRAMS` entries remain unchanged. The test catalog retains
every legacy child, including recursive FUZZ selection. The child is now
`user/src/test_init/fuzz.rs`, unchanged apart from its allocated
`ABSD_FUZZ_FIXTURE_V1` identity. Fixed seed, 4000 rounds, six-child bound,
rights/descriptor/PID rollback controls and kill/reap order are preserved.

Both init profiles use `user/src/init_bootstrap.rs`: the exact selected-child
spawn, selected PID check, 500-tick wait-any and adopted-descendant drain.
Production shell and USB step 1 retain their arguments. Fuzz closes startup
Machine authority immediately and retains the predecessor's enrollment-build
refusal before spawning; only machine-recovery mode 16 retains that handle.
No bootstrap or supervision policy is copied into a test implementation.

`make fuzz-test` selects the existing `make fpu-build` artifact through
`fuzz-iso`; the linked profile is checked before ISO creation. Its native
assertions are unchanged. Ordinary `make build` omits the Fuzz child and
refuses selected mode 2 before assigning BootMode::Fuzz. At that slice,
kernel-private Fuzz verdict separation remained #188 work;
the kernel slice below now owns it. Shared counters and default mode 0
remain unchanged.

V7 requires all four fixture identities, rejects every earlier private init
identity and checks loaded Fuzz scenario signatures with the other extracted
families. The actual capacity self-test reads the moved source. Host cache,
wrong-override, fixture swap/omission, stale identity and loaded contamination
controls do not establish native behavior. Native Fuzz, production refusal,
actual production shell/USB and served checks remain steward-owned.

## Mode 0 suite source seam: preparation only

At predecessor `e32d01002d0dc38b7d45fe8f155b4ad19753ca68`, the remaining
mode 0 suite and its helpers still occupied production init. Their source
now lives in `user/src/init_suite.rs`: the suite driver, its 36 tail helpers,
the Machine-right test and the client/service baseline helper. Function
bodies, ordering, assertions, errors, constants and output records are
unchanged. Production init still routes mode 0 to this suite. The module
imports the existing parent bindings, including the single `MACHINE` static;
there is no new authority store, transfer or copied supervision flow.

`user/src/init_topology.rs` owns the same topology reservation, process
census and multicore service reservation routines. Init and the suite call
that one implementation. Its private operation numbers and refusal behavior
are unchanged. External, durable, block, net and served paths retain these
production checks. The actual capacity source test reads the suite module;
its syscall/table implementations and substitution endpoints are unchanged.

This source seam does not remove the suite from production images. V7,
four fixture identities, catalog IDs, profile admission, boot defaults and
all native callers remain unchanged. Host source comparisons and artifact
checks do not establish native execution or performance equivalence. Smoke
exercises the moved suite; whole-RAM and default/SMP pressure boots also
reach it. The kernel suite and served paths exercise shared topology checks;
production shell/USB retain their existing bootstrap implementation.

### Follow-up artifact-switch caller plan

This matrix is the required next-step plan, not an implemented or admitted
artifact switch. The switch must be atomic with its affected callers. Keep
every existing positive suite assertion on an explicit suite artifact and
retain separately named checks of actual production init. Do not relabel a
test-init boot as a production boot. Kernel-private suite hooks remain #188.

| Current consumer | Consequence of moving mode 0 to test-init | Planned replacement and production coverage |
| --- | --- | --- |
| `make iso`, `run`, `smoke` and the no-option development GRUB entry | The default suite can no longer run in a production kernel. | Give the suite an explicit test-init build/ISO and explicit `suite` selection; route smoke and its complete oracle to that image. Keep an explicit production shell ISO/session and served boot. Decide the bare production kernel's no-option behavior before implementation; an interactive shell is the proposed useful default, while explicit production `suite` must refuse. This decision is not made by this precursor. |
| `whole-ram-iso` / `whole-ram-test` and capacity/allocator boots that reach mode 0 | Their userspace capacity assertions need the suite artifact. | Use an explicit suite image with the same RAM maps, cuts, bounds and complete oracles. Keep an actual production allocation/served boot separately; a suite pass is not proof of production startup. |
| SMP controls' `ordinary` and `kernel-only` cases | Their positive suite runs would cease to test production init. | Preserve the existing positive suite/foundation assertions in named test-suite cases using an explicit test companion. Retain an actual production shell session with the required CPU/kernel-only options, command, exit and reap checks; add a separately named production suite-refusal case. Keep production build/mode/conflict guards on production artifacts and lifecycle cases on test-init. |
| `smp-user-regression.sh default` and bare `smp-user-test` / scheduler qualification boots | Their default userspace workload is the suite, including pressure reservations. | Require an explicit suite/prototype test artifact and suite option for these cases. Keep block/net/external/AP-app production cases on production artifacts. Preserve all pressure, timer, PID, reclaim and case-count assertions; build test and production SMP variants explicitly rather than inferring from files. |
| Device and IOMMU qualification entries that currently fall through to mode 0 | Their post-probe suite portion needs explicit test composition. | Inventory each actual fall-through before the switch, then select the suite image only for that portion. Keep real production block/net/durable service probes on production images and retain each existing device oracle. Record kernel-only early-return cases separately; they never proved production init startup. |
| Physical and survey menus containing a `suite` entry beside other modes | One shared image can no longer serve both the suite and production entries. | Package separate named production and block-read-only test ELF companions; direct only the suite entry to the latter. Check every menu's selected ELF/profile before ISO creation. Preserve diagnostic/early-return entries and their labels. Hardware execution still requires the owner's separate authorization. |
| Fault, framebuffer, ACPI and other kernel-only controls that terminate before PID 1 | No production-init coverage is lost where the suite never ran. | Preserve their exact production/kernel artifact and early-return oracle; do not reroute them merely because they share an ISO prerequisite. Confirm each path in the caller inventory before changing prerequisites. |
| Production shell, USB console step 1, external/durable/block/net and served matrix | These remain production paths; they must not acquire the suite artifact. | Continue on actual production init with the exact existing bootstrap/topology/supervisor implementation. Run real shell/USB clean shutdown and the full served matrix on the composed pair; test-suite PASS cannot substitute. FSD exit/hang fixture extraction is a separate future seam. |
| Direct host source consumers | Their extracted source ownership changes, not their endpoint contract. | Keep the capacity adapter on the real suite source and the other six adapters on their real production routines. Retain actual paired platform decoder checks and exact source identities. |

Admission for that follow-up requires a closed caller inventory, an explicit
bare-production-default decision, all build/runner/profile changes together,
stale/wrong/contaminated artifact refusal, and unchanged positive suite and
production assertions. A runner change needed for a production shell session
must be validated offline against its real emulator/SSH/units and a fresh
output root before any live qualification occurrence. No new launcher
framework or permissive mock follows from this matrix. Preserve historical
run identities; future source and apparatus identities are recorded beside
their own product inputs. The steward owns scheduling and integration; owner
gated routing, criteria and physical actions retain their existing boundaries.

## Kernel Fuzz verdict extraction: #188 slice 3

From accepted predecessor `3e528e7d6b2cfa0c4816559887825ceab88711f9`,
`BootMode::Fuzz` and `src/suite_fuzz.rs` compile only with `test-init`.
The same verdict runs at the same finish point, reading the real shared
RuntimeStats, process/object tables and allocated-frame count. Init status,
reclaim and nonzero refusal requirements, records and exits are unchanged.
Those counters also serve the retained default suite and other policies;
none of their fields, increments or enforcement are removed or gated.

Production still recognizes `fuzz` and refuses it before selecting the
unavailable mode. `make fuzz-test` keeps its explicit test artifact and
complete native oracle. Loaded composition checks exclude `FUZZ status=`
and `FUZZ FAILED` from production and require them in test. The child's
longer success records also contain the `FUZZ OK` suffix, so that suffix
alone is not a kernel-verdict discriminator. Native acceptance still checks
the exact success line and every prior verdict condition.

V7, four child identities, ABI/catalog numbers, build selection and all
other family/stale-version checks are unchanged. Real cache controls cover
wrong overrides, loaded contamination, missing verdict tags, debug-only
data and clean production recovery. These are bounded project-artifact
composition checks, not authentication of arbitrary binaries or proof of
native behavior. The default-suite artifact switch and its production
coverage/default decisions remain held; this slice does not admit them.

## Stopped-pipe-wake control: #188 slice 4

From accepted predecessor `c99af1b5c5a931932997248ae0c2d181d67fd9ab`,
only `stopped_pipe_wake_control` and its original late lifecycle call compile
with `test-init`. The exact control now lives in
`src/smp_stopped_wake_fixture.rs`, re-exported by `smp_fixture` in that
profile. It still uses the real process/pipe tables, VM translation and
`wake_pipe_waiters`, checks Requested stop preserves state/context/user
memory/queued bytes, and performs the same release and termination. Its
single original atomic counter and terminal requirement stay in the parent.

The selector is exactly `smp-lifecycle`, mode 13. Use the existing explicit
test companion for lifecycle/preempt controls. A production kernel must
refuse that token before starting init; use the existing two-vCPU control
envelope to reach that profile refusal. No native oracle is changed.

This is not full SMP fixture separation. Shared terminal policy, BootMode
variants, AP transport, stop/reclaim/publication, wait qualification, device
first-poll paths and operator behavior are unchanged. The production waker
and all its enforcement remain shared; the test contains no substitute
implementation. No owner-held default/coverage decision is made here.

Loaded composition checks exclude `stopped-wake fixture spawn failed` and
`fixture user stack not mapped` from production and require them in test,
including real missing/contamination/debug/cache recovery controls. V7,
four fixture identities, catalogs, ABI and build selection are unchanged.
Targeted operator production and test-SMP builds validate availability; host
checks are not native execution, arbitrary-binary authentication, byte
identity or performance evidence.

## Created-child stop control: #188 slice 5

From accepted predecessor `9ab9f52e90987c6ca93d4ab2fa41dbf2f9fb5970`,
only the four-function Created-stop control compiles with `test-init` in
`src/smp_created_stop_fixture.rs`. Its installation, exact prepublication
serialization gap, AP stop callback and post-departure observation retain
their original bodies and lock/CPU/token/handle/state/TSC requirements.
The original `CREATED_PID` and `CREATED_ABORTED` atomics stay in the parent,
with the same getter and terminal requirement. No production stop or
rollback implementation is copied into the control.

The matching attachments in main, syscalls and sched are cfg attributes
only. Ordinary spawn still constructs the child, installs its handle,
checks real parent stop and frame admission, rolls back unpublished children
on refusal and activates only at the original commit. The shared
`smp_user::created_gap` remains. Real departure, drain, reclamation and
parent wake logic are unchanged; only the private scenario callback is
conditional. AP transport, remaining lifecycle/wait/device/operator paths,
BootMode variants and common terminal policy stay unchanged.

Use exact token `smp-created-stop`, mode 14, for the existing explicit test
companion's Created-stop control. A production kernel must refuse it before
init startup in the existing two-vCPU SMP envelope. The unchanged
`smp-user-controls.sh` created case exercises this control and retains the
same `created_aborted() == 1` terminal requirement. Keep its separate
production `smp-user-test` prototype; an operator artifact is not that
prototype. No native runner or verdict changes here.

Loaded composition controls exclude `Created spawner not CPU-owned` and
`Created spawner stop was not committed` from production and require both
in test, with real contamination, missing-tag, debug-only, override and cache
recovery cases. V7, four child identities, catalogs, ABI and build selection
remain unchanged. This is another partial SMP fixture subtraction, not full
SMP removal or native, authenticity, binary-equivalence or performance
proof. The mode 0/default/coverage decisions remain owner-held.

The same private control is the sole consumer of AP entry points
`install_bsp_stop_fixture`, `start_bsp_stop_fixture`,
`poll_bsp_stop_committed` and `complete_bsp_stop_fixture`; these functions
and the parent `CREATED_PID` declaration are now test-init-only too. Their
bodies, signatures and initialization are unchanged when compiled. The AP
worker, command 2, callback storage, token/commit fields and shared
transport remain exact. `CREATED_ABORTED`, its getter and the terminal
requirement remain unconditional. AP source differs only by four cfg
attributes. Syscalls source also has the required rustfmt line expansion
of the same unsafe expression; whole-file preservation normalizes only
that exact expression after removing the two cfg attributes.

## Lifecycle post-drain observer: #188 slice 6

From accepted predecessor `175396160bcfa6238d347772f682d3e6ac794dcf`,
`on_drain` and its original guarded scheduler attachment compile only with
`test-init`. The exact body and Rustdoc live in
`src/smp_lifecycle_drain_fixture.rs`, with pub(crate) visibility inside the
private kernel binary module. Original parent storage, mapping_pin getter,
atomic orders, sampled ticks, assertions, report, reset and counter updates
are preserved. No mechanism or state implementation is copied.

The scheduler differs by one cfg attribute only. Exact token/PID/epoch,
state and stop checks, depart_cpu, modern_smp departure and real stop
completion/reclamation still execute before the observer's original point;
real ap::complete_drain still follows it unconditionally. Main, AP, syscalls,
all other parent functions/statics and common terminal requirements remain
unchanged. The unchanged startup-drain host source consumer runs before and
after, exercising actual ordinary startup/departure/wake paths. This is a
partial private observer extraction, not full SMP removal or gating of
production fence/authority checks.

Use exact `smp-lifecycle`, mode 13, the existing two-vCPU envelope and
explicit test companion for native lifecycle/preempt controls and the
production refusal. Existing drained/trace counts of four and stopped-wake
count of one remain. Keep the separate production smp-user-test prototype;
operator feature availability does not replace it. Native verdicts and
runner criteria are unchanged and remain steward-owned.

Loaded controls exclude `AP stop was not observed exactly once` and
`AP departure was not acknowledged exactly once` from production and require
both in test, with real contamination/missing/debug/override/cache recovery.
V7, four child identities, catalog, ABI and existing feature/build selection
stay unchanged. Observed source/ELF/section data do not establish native,
authenticity, binary equivalence, runtime memory or performance claims.
Mode 0/default/coverage decisions remain owner-held.

## Remaining lifecycle assembly: #188 L1

From accepted predecessor `6e4da17ee89e048a992ec30ccaad79fae7a4676d`,
all five remaining lifecycle assembly functions compile only with test-init
in `src/smp_lifecycle_fixture.rs`: callback installation, request observation,
post-publication rendezvous, private AP claim and private AP run callback.
Bodies, Rustdoc, parameter/return/unsafe signatures and protocol retain their
original behavior; three re-exported names narrow to pub(crate) inside the
private kernel binary module. No production implementation is copied.

Main differs by one matching cfg and syscalls by two. AP differs by
fourteen cfg attributes: eleven private entry/query definitions and the
LogicalUser, BoundedHandler and MappingContinuation variants of FixtureMode. Real construction, activation,
stop/waiter state, signal/ACK/departure/drain and all shared guards remain
exact. The AP command workers, callback/token storage, counter increments,
lock probes, actual scheduler and operator code are unchanged for L2. Common
ap::fail_closed and C1 trigger/guard paths remain in place.

Nine original parent fields gain test-init cfg without relocation, new
storage or changed types/initializers: EXPECTED_PID/SLOT, NEXT_MODE,
STOP_REQUEST_PID/SLOT/EPOCH/TICK and STOP_OBSERVED_BASE/STOP_ACK_BASE. The
existing test-only drain observer imports those same fields. Every other
parent function/static/getter and common terminal requirement stays exact,
including mapping/drain/trace/latency and Created/stopped-wake counts. L3
verdict/mode/getter-state closure is not part of L1.

Use existing explicit test companion with `smp-lifecycle` (mode 13) in the
two-vCPU envelope, unchanged lifecycle/Created/preempt native controls and
production refusal. Keep the separate production smp-user-test prototype;
operator availability evidence is not that artifact. Lifecycle drain/trace
counts remain four and stopped-wake one. Native outcomes stay steward-owned.

Loaded controls now exclude `SMP STOP phase=request pid=` and
`unexpected lifecycle child publication` in production and require both in
test. Real contamination, missing-tag, debug-only, override and cache
recovery checks retain all prior families, V7/four child identities, catalog,
ABI, CLI and feature/build selection. These observations are bounded
composition evidence, not native, authenticity, equivalence, runtime-memory
or performance proof. L2 follows accepted L1; L3 and the owner-gated
C1/N1/U1/U2 profile/caller work remain outside this change. Mode 0/default
and replacement coverage stay held.

The three variant constructors occur only in the moved claim callback;
EarlyStop remains for the unchanged backend. This narrows a private,
kernel-internal type in production and may change its internal Rust layout,
as explicitly accepted for this profile boundary. Test-init retains all four
original variants in order. No supported ABI, persisted schema or layout
compatibility across profiles is claimed. AP bootstrap assembly still takes
the same scalar CR3/stack inputs; worker functions, StopToken, UserReturnKind,
counters and increments remain source-exact. No warning allowance or fake
production constructor is introduced.


## Dedicated AP fixture backend: #188 L2

From accepted L1 predecessor `a2b118a60afe87880b491444e9cf1714a01ef70b`,
the six dedicated backend functions compile only with test-init in
`src/ap_fixture.rs`: ap_victim_entry_gate, ap_fixture_run_current,
wait_for_observed_stop, assert_ap_departed, run_one_fixture and
run_bsp_stop_fixture. Bodies, Rustdoc and calling signatures stay exact;
only the two worker names narrow to pub(super) for private parent access.
The scalar ap_enter_victim assembly ABI and both exported Rust callbacks
remain unchanged. Stack/CR3/TSS entry, request suppression, return pivot,
post-departure ACK publication and atomic ordering retain their behavior.

The shared `ap_boot.S` prefix, including the SIPI trampoline and AP interrupt
stubs, is byte-exact. Its original private victim-entry tail lives in
`ap_fixture.S`, with only the original section and code64 directives added
for separate assembly context. This tail is compiled only in test-init.
The shared boot assembly remains unconditional. Parent command arms 1 and
2 gain cfg; command 3's return guard, command 4's lock probe, command 5's
real scheduler, their CPU guards and the fail-closed fallback remain exact.
Production has no fixture command 1/2 implementation.

The five private types FixtureMode, VictimLease, ClaimFixture, RunFixture
and StopBspFixture are test-init-only. Thirteen original storage declarations
gain cfg without relocation or changed initializers: CLAIM_FIXTURE,
RUN_FIXTURE, STOP_BSP_FIXTURE, ACTIVE_LEASE, BSP_STOP_SLOT/PID/EPOCH/COMMITTED,
AP_SAVED_RSP, AP_BOOT_CR3, AP_ENTRY_STACK_TOP, AP_TSS_RSP0_ADDRESS and ACK_COUNT.
The private store_token helper and ap_enter_victim declaration also gain cfg.
The original trampoline-installation id == AP_ID block gains one cfg. Its
only three omitted production writes initialize AP_BOOT_CR3 from boot_root,
AP_ENTRY_STACK_TOP from entry_stack_top(id), and AP_TSS_RSP0_ADDRESS from
addr_of_mut!(AP_TSS[0].rsp). The shared SIPI copy/patches, descriptor setup
and SeqCst fence are unchanged. This supersedes the L1 section's deliberate
retention of these private backend definitions. Test-init retains the same
four mode variants, original storage and complete backend.

StopToken, UserReturnKind, common REQUEST/ACK transport and claim/resource/
handler state, IPI observation and its counter increment, signal_stop,
poll_departed, complete_drain, fail_closed, kernel lock and actual scheduler,
operator, wait and device consumers remain unchanged. Private Rust layout
is not a persisted or exported state schema. No live replacement, new
transfer rule, public ABI or feature is introduced.

An existing ordinary multicore production startup path builds with
`smp-operator,frame-admission-v0` and boots the established served inputs
with `durable=1 net fsd served smp-operator=2 acpi-poweroff` and two vCPUs.
Operator admission requires both features and net/fsd/served. Configuration
selects two CPUs; main starts the shared kernel-only AP path, then starts
the user scheduler and waits for operator readiness. A smp-operator-only
build checks availability but does not admit that runtime path. Actual
native startup and served outcomes remain the steward's responsibility.

Loaded artifact checks remove `AP claim callback missing` and
`AP BSP-stop callback missing` from production and require them in test.
The mapped `AP run callback missing` was already absent in production;
it is not counted as newly subtracted. Controls retain prior families,
V7/four child identities, contamination/missing/debug-only checks, explicit
companion, overrides and cache recovery. These are bounded composition
observations, not authenticity, binary equivalence or native proof.
Existing smp-lifecycle mode 13, smp-created-stop mode 14 and preempt controls
remain unchanged. Lifecycle drain/trace counts four and stopped-wake one,
and Created abort count one remain. L3 waits for accepted L2; C1/N1/U1/U2,
Mode 0/default and replacement coverage retain their existing holds.


## Production AP startup control correction

The existing `smp-user-controls.sh` kernel-only case now uses
`default smp-kernel-only`: the first word selects the ordinary boot mode,
and `options()` can see the later AP-startup option. This follows the
production mode-word convention already used by `acpi-test.sh`.
The case requires `SMP AP KERNEL ONLY ONLINE`; its unchanged common success
checks also require exactly one `ABSD BOOT OK` and reject panic/failure
records. Boot success alone is insufficient evidence of AP startup.

Previously the case supplied only `smp-kernel-only` as word 1, which the
option iterator skips, and checked only general boot success. Those old
case results do not establish AP startup. The separate native comparison
on the L1 and L2 predecessors found no online marker with the old command
and an online marker with a prefixed command; retain that distinction.

All other six user-control and five preempt-control invocations preserve
their mode/option placement. Lifecycle, Created-stop, build-gate and the
mode-gate trigger intentionally use their first words as modes; conflicting
adds its fixture option after the qualification mode. Preempt cases retain
external, pressure or benchmark mode words and their required/absent
options. This corrects test apparatus only, with no kernel source, parser,
feature, product rebuild or product behavior change. Native acceptance of
the corrected controls remains with the integration steward.


## Private SMP mode, verdict and state closure: #188 L3

From accepted predecessor `2edc67c611ef32f0ed5e9c8e6726841ad36277e8`,
BootMode::SmpLifecycle and SmpCreatedStop compile only with test-init.
The main mode selectors use the existing explicit test-init/refusal block
pattern: test retains the kernel-only requirement, callback installation,
mode assignment and mode 13/14 constants; production retains the identical
INIT PROFILE REFUSED startup mode and exit 1. Token recognition and earlier
AP startup sequencing remain unchanged, including the two-vCPU envelope.

Six original parent fields and exact getters become test-init-only:
DRAINED/drained, MAPPING_PIN/mapping_pin, CREATED_ABORTED/created_aborted,
STOPPED_WAKE_REFUSED/stopped_wake_refused, STOP_TRACE_COUNT/stop_trace_count
and MAX_STOP_FENCE_TICKS/max_stop_fence_ticks. Storage, initializers and
atomic loads remain unchanged. Real wait/device-first-poll functions,
WAIT_CASES and DEVICE_FIRST_POLL_ARMED retain their production consumers.
This changes private Rust availability, not an exported state schema or ABI;
test-init retains original enum order and private state behavior.

The shared External/Durable/Net terminal arm stays available. Only the SMP
alternatives, labels, private failure predicates, Created status -1 mapping
and lifecycle latency output become conditional. Common status 0, frame
baseline, process/object-table accounting, nonoperator wait count 5,
NIC/block output and operator retirement/workload/end order retain their
behavior. Test retains lifecycle drain/trace counts 4, stopped-wake count 1,
no mapping pin or AP failure; Created retains abort count 1, status -1 and
no AP failure. Default Suite, RT, Hostile, Fuzz, FPU and Shell terminal
policies are unchanged. No common implementation is copied or new terminal
runtime helper introduced.

Loaded production checks exclude SMP-LIFECYCLE and SMP-CREATED-STOP and
require both in test, alongside all prior families and V7/four child
identities. Real contamination, missing-label, debug-only, override and
cache recovery remain. These are selected composition witnesses, not
identity authenticity, exhaustive fixture absence, runtime equivalence or
native acceptance. The corrected production kernel-only control requires
AP-online plus one ABSD BOOT OK. Existing lifecycle/Created/preempt/native
refusals/ordinary/USB/served remain the steward's acceptance work; operator
host availability alone does not establish served operator runtime.
The mapped SMP closure does not complete #188: C1/N1/U1/U2 profile/caller
work and mode 0/default/replacement coverage retain their existing holds.

Compiler-derived closure also gates the sole-fixture `ap::failed` accessor
and parent AtomicBool/AtomicU64 imports. The shared FAILED array, its boot
checks and failure publication remain unchanged; the accessor body stays
exact in test-init. No warning allowance or fake production use is added.

## Mode-0 artifact switch: #185

Owner decision, 2026-11-08: option A. A production kernel booted with an
exactly empty command line starts the authority-free console shell. The
mode-0 suite is test-init only. #144's managed local login
(platform `docs/LOCAL-CONSOLE.md`) remains the intended long-term production
entry; this shell does not follow that login model and does not replace it.

**Default by profile.** `src/boot_line.rs` classifies the whole Multiboot2
structure: Absent, Malformed, Empty or Text. Malformed covers a truncated or
oversized tag, a list without its end tag, a duplicate command-line tag, a
missing NUL and an interior NUL. GRUB's `multiboot2 PATH WORDS` passes only
WORDS, so a loader that prefixed the path presents an unknown first word.
`default_start` decides only for boots that reached no explicit mode:
- test-init: every such line runs the suite, including explicit `suite` and
  fall-through kernel options (`xhci-probe`, `whole-ram-test`,
  `tsc-calibration-stall`, `fault-test`, `handoff-negative-test`, ...);
- production: an Empty line starts the shell; every other line, including
  `suite`, an unknown word, Absent and Malformed, prints `INIT PROFILE REFUSED
  startup mode` and exits.
`smp-user-test`/`smp-user-bench` boots spawn SMP_USER rather than init and
skip this decision. `INIT_MODE_SUITE` joined the test-only set in
`init_profile::accepts`. Host tests cover empty, word, truncated (every cut),
missing-NUL, interior-NUL, absent and duplicate cases against the real parser.

**Authority-free shell.** Init still spawns SHELL with no copied handle. The
kernel checks the child's actual handle table at spawn in every
BootMode::Shell boot. Exactly one Console handle prints `SHELL AUTHORITY
handles=1 kinds=console`. Anything else prints `SHELL AUTHORITY REFUSED
handles=N` and ends the boot. This is the same unconditional code in both
profiles; it is a runtime invariant, not a test fixture. Init still closes the machine
handle in shell mode. The shell and its children receive no block, NIC,
file-server or diagnostics handle and no admin or recovery grant.

**Userspace move.** `init_suite` and its topology/machine bindings moved
unchanged from production init into `test_init`, which keeps the machine
handle for the suite exactly as production did. Loaded-artifact checks add
`SUITE_SCENARIO` (`init: spawning demonstration programs`, `machine handle
took a right outside its kind`): absent from production, required in test,
with contamination and missing-tag negative controls. The kernel-side suite
verdict (`src/suite.rs`, BootMode::Suite) remains compiled in both profiles;
gating it is #188.

**Callers.** Callers moved by artifact, not boot line, in the same change:
- `run`, `smoke`, `debug`, `tsc-calibration-*`, `fault-test`,
  `whole-ram-test`, `xhci-test` (all probe ISOs and the default control),
  `xhci-controller-test`, acpi `full-smp2` and `mutants` use the test-init
  kernel (`suite-iso`, `build/absd-suite.iso`). Acpi kernel-only cases keep
  the production kernel. `mutants` also fails if a mutant is refused before
  the suite runs.
- smp-user-controls: `suite-ordinary` and `suite-kernel-only` on the test
  companion, plus `production-suite-refused`.
- check-smp-up-prep: `handoff-negative` and `parked-ap` use the test-init
  kernel; the BSP refusal stays on production.
- smp-user-regression `default` and smp-bsp-pressure-run require a test
  kernel built `test-init smp-user-test`.
- Physical and survey menus (steward-approved; no physical host touched):
  only their `suite` entries boot `/boot/absd-suite-kernel`, built
  `block-read-only test-init`. Every other entry stays on the production
  read-only kernel. physical-iso-gate.sh keeps every existing check and then
  runs `check-physical-suite-kernel.sh`. That script refuses an ISO whose suite
  ELF is missing, differs from the build, lacks the read-only banner, carries
  write-path code, is not test-init, or whose entries mix the two ELFs.
  `scripts/test-physical-suite-gate.py` shows each refusal firing.
- Production coverage: `production-default-test` runs a no-option boot:
  authority record, a command and its output, the machine probe exiting
  BadHandle, the NIC probe failing and the block probe refused, then
  `quit`, reap and a clean exit. A `shell smp-kernel-only` session runs on
  two CPUs. The served matrix and production shell/USB/external/durable/net
  paths are unchanged and run natively.

Not established here: native execution of any of the above, which needs
QEMU on a build host; physical runs; and removal of the suite programs
from the production catalog. The production shell still lists them.

## Kernel suite verdict: #188 slice 0

From accepted predecessor `98f2ecf`, the mode-0 arm of `finish_process_suite`
compiles only with `test-init`, together with its private helpers (the
refusal ledger, frame and stack bounds, `StackGrowthAudit::passes`). That arm
is the FRAMES/COUNTERS report, the lifecycle, ABI and stack predicates, and
`USER PROCESS SUITE FAILED` / `... OK` records. The common terminal policy
for External, Durable, NetProbe and Shell, the shared counters and their
enforcement are unchanged in both profiles. Since #185 production cannot select
BootMode::Suite: every explicit mode sets its own, and the empty line selects
Shell. If a production boot still reaches the end without a verdict
arm, it prints `BOOT VERDICT REFUSED no production verdict for boot mode` and
fails. `KERNEL_SUITE_VERDICT` (`USER PROCESS SUITE FAILED`, `SUITE
PREDICATES`) joins the loaded-artifact families: absent from production,
required in test, with contamination and missing-tag controls. The
BootMode::Suite variant remains in both profiles as the initial value.
machine-recover-test keeps it, which is harmless (S6): that boot ends by a
machine reset before any verdict.

## Core/AP negative triggers: #188 C1

Owner rule (absd-coord #188, 2026-11-08): artificial fault triggers are
compiled out of ordinary production. From `98f2ecf`, three C1 triggers
compile only under `cfg(any(feature = "test-init", feature = "smp-user-test"))`:
- `bsp-refusal-test`, with its `BSP REFUSAL FIXTURE` record;
- the `handoff-negative-test` flag, its arm sites and the post-switch
  `assert_departed` call;
- `smp-ap-user-refuse` / `smp-ap-rt-refuse`, which cover `UserReturnKind`,
  `trigger_user_return_refusal`, AP command 3, `ap_resume_guard_negative`,
  the BSP probe and the kernel-only-AP selection by those words.

`smp-user-test` is a qualification-only prototype feature: no ordinary,
operator, served or physical image is built with it. The mandatory
protections these triggers exercise stay in every profile:
- the entry `is_bootstrap_processor` refusal and `refuse_application_processor`;
- `assert_departed` on its ordinary paths;
- the scheduler's AP user-return guard.

In production the old words reach no mode and print `INIT PROFILE REFUSED
startup mode`. AP command 3 there takes the existing fail-closed arm.

Loaded-artifact family `C1_TRIGGERS` holds the three fixture records. An
ordinary production kernel carrying any of them is refused. Ordinary
production is identified by the prototype gate's refusal text, `SMP USER
TEST REQUIRES smp-user-test BUILD`, which every non-prototype build carries.
smp-user-test prototypes may carry the triggers. The test kernel must carry
them all. check-smp-up-prep boots `bsp-refusal-test` and
`handoff-negative-test` on production, which must refuse, and runs both
fixtures on the test kernel.

## xHCI injected controller faults: #188 U1a

From `4adbe97`, every `xhci-fault=` kind except `masked-vector` compiles only
with `test-init`. That covers the Fault variants and their parse entries,
plus each injection branch:
- scratchpad-alloc, run-timeout, interrupt-storm (with `inject_storm`), short-read;
- early-reclaim, command-timeout, foreign/malformed/stale-event (the event
  substitution slot), bad-slot, bar-bounds;
- late-msi (with `post_late_msi`).

`masked-vector` stays because the shell USB keyboard's masked case shares
it; slice 3 owns it.

Unchanged in every profile: the real refusal, rollback, ownership,
reclaim-refusal and short-packet mechanisms these faults exercise, and
`xhci::qualify` with rounds, hotplug (already an external QMP fault) and
observation.

A production `xhci-fault=<test kind>` prints `XHCI FAULT UNKNOWN` and
exits. The xHCI tests already boot test-init kernels (#185).

Loaded-artifact family `U1_FAULTS` holds three `XHCI FAULT INJECTED` records:
absent from production, required in test, with contamination and
missing-tag controls. The firmware-ownership model (`xhci-firmware=`) and
the scratchpad/PAGESIZE substitutions are slice U1b.

## xHCI firmware model and capability substitutions: #188 U1b

The modeled firmware owner compiles only with `test-init`:
- `xhci-firmware=` and its `Behaviour` and `Firmware`;
- the spliced USB Legacy Support capability;
- the `Model` slot and its register hooks;
- the extended-capability next-pointer splice;
- `report_model`.

The `xhci-scratchpads=` / `xhci-pagesize=` value substitutions compile only
there too. Production always reads the controller's own HCSPARAMS2 and
PAGESIZE. Its model report type is uninhabited, so every model slot is
provably empty.

Unchanged in every profile: the real USB Legacy Support handoff, its
ownership checks and refusals, and scratchpad allocation, DMA checks and
reclaim.

Production refuses `xhci-firmware=` (`XHCI FIRMWARE MODEL UNKNOWN`) and the
two substitution options (`XHCI OPTION VALUE INVALID`). The model's host
tests in the library are unchanged. `U1_FAULTS` adds `XHCI FIRMWARE MODEL
behaviour=` and `source=device next=substituted`.

## NIC and USB-keyboard fault hooks: #188 slice 3

These hooks need production init (net-probe, net/served, the shell USB
keyboard), which test-init refuses. So they compile only into the
qualification-only `fault-qualification` feature on the production init
profile (`make fault-qualification-build`, `build/fault-qual`). It is never
used for an ordinary, operator, served or physical image. One entry-time
function, `refuse_unavailable_fixture_words`, runs right after serial
initialisation. That is before the PCI bus-master snapshot and every storage,
NIC or xHCI probe. It refuses each fault word the build lacks:
- `FAULT FIXTURE UNAVAILABLE nic` / `... usb-keyboard`;
- `XHCI FAULT UNKNOWN` for any `xhci-fault=` (in fault-qualification, any
  kind but masked-vector);
- `XHCI FIRMWARE MODEL UNKNOWN`;
- `XHCI OPTION VALUE INVALID`.
The real driver rules stay in every profile: ring-head validation and
disable, the no-carrier transmit rule, keyboard recovery and its fences,
and the MSI-X enable path.

Kept hooks, each with the case only it can produce:
- `nic-ring-fault`: an out-of-ring receive head reported by the device.
  The current external harness does not demonstrate one.
- `nic-tx-hold` / `-stuck`: a descriptor held while carrier is down, then
  released, or never. QMP `set_link` gives real carrier loss and platform
  link-matrix already uses it on real served binaries. The current external
  harness does not demonstrate a held descriptor.
- `usb-keyboard-recovery-test=late-entry`: an interrupt entry after
  retirement.
- `usb-keyboard-recovery-test=reset-timeout`: a pending HCRST observation.
- `usb-keyboard-recovery-test=enumeration-hold`: deferred enumeration
  completion. QMP device_del/device_add re-enumerates for real; the current
  external harness does not demonstrate a delayed completion.
- `usb-keyboard-test`: the input/event race and the shell console test.
- `usb-keyboard-fault=masked-vector`: a masked MSI-X vector.
None is shown to be fully covered by an external case, so none is dropped.
`FAULT_HOOKS` attests six of the seven hooks by their records: ring fault,
transmit hold, console race, and the three recovery substitutions through
their shared `USB KEYBOARD RECOVERY FIXTURE` prefix. masked-vector prints no
record of its own. Its compile-out rests on the build-time predicate and the
native production refusal.

The transmit-hold and keyboard-recovery selections become constant-false
predicates outside the feature (`e1000::tx_hold`,
`KeyboardRecoveryTest::active`, `Fault::masked`). Their fixture branches,
records and the injectors (`inject_rx_head_fault`, `arm_tx_hold`,
`inject_late_entry`) compile out.

check-init-profile gains `--kernel fault-qualification`: every production
rule applies, and all `FAULT_HOOKS` records are required. Ordinary
production refuses any of them.

Callers moved by artifact:
- usb-keyboard-iso masked, console-test, recover-late-entry/-reset-timeout/
  -enumeration-hold and combo-test;
- net-iso fault, hold and stuck;
- i219-test's fixture-word cases.

Platform link-matrix (tx-hold, disabled-nic) and net-matrix (dead NIC) must
build the kernel with `EXTERNAL_KERNEL_FEATURES=fault-qualification`. That is
a platform companion change. The shell program's `usb_console_test`
userspace mode moves in slice 4 (below).

## Production catalog clean-up: #188 slice 4

Owner decision 2026-11-09 (absd-coord #188): the ordinary catalog keeps its
production consumers (init, shell, external-workload, block-probe,
external-reader, owner-1..4, nic-probe, file-server, machine-probe, smp-user,
logd) plus exactly four demonstrations, each a single piece of ordinary
process behaviour: `hello-b` (output, exit 0), `exit7` (nonzero status
propagates), `sleeper` (stays alive for a bounded time, then ends) and `trap`
(an abnormal process failure is contained). `sleeper` and `trap` run only
when deliberately invoked from the shell; no production init mode spawns any
of the four. The demonstrations are examples, not qualification.

Every other suite program is embedded only with test-init: hello-a, fault,
fpu, privileged, heap, unmapped, overflow, cell, shared, readonly, watcher,
piper, multi-handle, stack-grow, stack-jump, orphaner, supervised-worker,
recovery-worker, service-client, client-service-worker, alloc-probe,
isolation and input-stream. Their slots stay, empty and named `reserved`,
exactly as fuzz and hostile-probe/rt-probe/fpu-mxcsr already do, so all 45
ABI numbers are fixed. A spawn of a removed number (and of the earlier
reserved slots 18 and 40-42) returns `SpawnError::UnknownProgram`, the error
an out-of-range number takes, decided by `user_program::lookup` before the ELF
loader; the shell reports it as `shell: unknown program NAME`, like a name it
does not know. A non-empty malformed image is still `BadImage`; no other program is substituted. build.rs does not emit the
removed ELF paths and build-user.sh builds the programs only for test-init.

Kernel references by number are classification or attribution only and need
no image: `uses_multi_start` (multi-handle, service-client,
client-service-worker, input-stream), the stack-growth audit role
(stack-grow, overflow) and the BSP-app refusal control
(`smp_app_pressure::omit_refusal`, supervised-worker, which only the suite
spawns). The stopped-wake fixture's `SLEEPER` use is test-init only and
sleeper is kept. None is changed.

The portability profile (a supplied `ABSD_PORTABILITY_ELF`) keeps hello-a, which
holds the supplied image, and fault; build.rs sets `absd_portability` for it.
Ordinary production builds carry neither.

The shell's `usb_console_test` mode is behind the user feature
`fault-qualification`, which build.rs passes only when the kernel is built
with `fault-qualification`. The ordinary and test-init shells contain none of
it.

check-init-profile locates the kernel's program catalog (the unique 45-row
table of name and image pointers in ABI order, read from the kernel ELF) and
binds each suite program to its own row. The test kernel's row for every
removed suite program must hold a non-empty ELF image, and where the program
prints a literal of its own (`SUITE_PROGRAM_MARKERS`) that marker must be inside
that image: a marker elsewhere, such as test init's expected output, proves
nothing. orphaner, isolation and stack-jump print nothing and are bound by
their non-empty ELF row alone. Production refuses every marker anywhere in the
kernel and refuses an available suite row; fault-qualification inherits that.
`USB_CONSOLE_TEST` is refused in production and required in
fault-qualification. check-init-artifacts inspects real builds, requires the
four kept demonstrations in production, and for each suite program erases only
that program's catalog image (and, separately, only its marker inside the
image) in a real test kernel and requires the refusal. test-init-cache-isolation
builds a fault-qualification kernel between the test and second production
builds. The catalog is a single `static`, so each image has one copy, and the
profile checks keep the identity-count rule. Synthetic fixtures for these rules
carry a generated catalog (`scripts/init_catalog_fixture.py`).

shell-test is unchanged: its demonstration commands are the four kept programs
plus `bogus`. A production spawn of a removed number, shell-test and
production-default-test remain native observations owned by the steward.
Platform binder note: the platform's `operator_boot_binding.verify_kernel_catalog`
required every row to carry its ABI name and a loadable ELF, so it already
refused production catalogs with reserved rows (slots 18, 40-42) before this
slice. The companion platform change accepts rows named `reserved` with no
image only for slots outside the production-required set (the consumers and
the four demonstrations, mirrored in the binder's `REQUIRED_AVAILABLE`), and
still refuses named rows with a missing or wrong ELF.
