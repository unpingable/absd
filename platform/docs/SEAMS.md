# ABSD seams log

Owner direction, 2026-11-06: note a seam whenever one shows up, even if nobody is going to cut it. The point is to judge future changes against known coupling, not to start refactors.

A seam is a place where two responsibilities are coupled through shared control flow, shared state or an incidental interface (log text, a literal, an inherited flag), and where a change on one side has broken, or could break, the other.

Kinds:
- **Observed**: a real failure demonstrated the coupling.
- **Suspected**: source inspection suggests it; no failure established. Some coupling is legitimate.
- **Retired**: the coupling was removed or no longer matters.

A seam is evidence, not an obligation. Never open an issue just because a seam exists.

Format: one row per seam. Keep it short. Link evidence. Add new rows; edit only the Status column.

| Kind | Seam | Coupled | How it bit (or could) | Evidence | Status |
|---|---|---|---|---|---|
| Observed | READY parsed from log output | sshd logging ↔ kernel bootstrap authority | Moving SSH LISTENING to stdout closed the gate early (logd refused); LOCAL READY on stderr never closed it | absd-coord #186 bootstrap audit FINDING-01; 9215b1d6 | patched (stream); real fix #186 |
| Observed | No bound on bootstrap window | init readiness ↔ kernel admission | A worker that is never ready leaves authority open forever | absd-coord #186 bootstrap audit FINDING-02 | owner decision pending; #186 |
| Observed | init self-tests inside production init | qualification ↔ production boot | Stale capacity literals in the suite blocked the union; the test modes ship in production | absd-coord #185 union/repair observations; 205dd06b, 21a154b8 | #185 |
| Observed | Capacity literals in tests and oracles | ABI limits ↔ every test that counts | 64/128 handles, 48/128 pipes and 11/20 channels broke smoke, hostile and served in turn | capacity sweep a80811b6 | swept; suite.rs still repeats counts (shared constants later) |
| Retired | Worker console framing | stdout ↔ stderr ↔ console line integrity | A host-key line was corrupted mid-line | #178 | fixed (cb267197/333ec64a) |
| Observed | Output aliases on one pipe | broker grants ↔ EOF semantics | A worker holding 3 writer handles never reaches EOF if it closes one | external-input-close fixture b8171bb6 | documented next to ROLE_STDOUT |
| Observed | Local console inherits the SSH paste machinery | ssh crate terminal ↔ local console | The record-recovery branch fired with no records; F1 abandoned prefix; F2 cancel | absd-coord #187 local-console review and contract pilot F1/F2 | narrowed; shared session #187 |
| Observed | Shell refusal ↔ session lifetime | sh input limits ↔ frontend session | Over 1 MiB on a plain path ended the session | #179 | local console fixed; non-PTY uses a shell-owned fresh-code discard |
| Observed | SSH transport ↔ receive buffering ↔ shell rearm | Sunset internals ↔ shell recovery | A safe rearm needs receiver-quiescent knowledge that Sunset doesn't expose | absd-coord #179 transport-boundary finding | design note only |
| Suspected | FSD and enrollment in the ssh crate | packaging ↔ ownership | Changes to fsd review as "ssh" changes | role map (pending) | #187 |
| Observed | Handle-kind containment claim | tests ↔ kernel handle tokens | A probe guessed integers and "proved" no Block handle | #183 | claim retired; proof needs an interface |
| Observed | Std port stubs | Rust std ↔ ABSD runtime | sleep, split_paths, temp_dir and fill_bytes panic instead of working | absd-coord #176 ordinary04 observation | sleep and split_paths fixed in review; others open |
| Observed | sh_host Feed ↔ runtime pipe cap | shell stdin redirect ↔ 256-byte pipe transfer | `wc -c < 40 MiB` takes 381 s against 6.5 s direct | #181 | Feed fixed; 1 KiB FSD pipe candidate implemented, measurement pending |
| Suspected | Kernel main.rs boot ↔ test modes | boot path ↔ qualification hooks | Test modes selected by boot options live in the production boot path | role notes | #188 |
| Observed | Refusal state ↔ control-prefix handling in one batch loop | local console refusal ↔ Ctrl-] selectors | After a refused line, the same batch's Ctrl-] l Enter still logged the session out | #179 review (c8940d99) | fix requested |
| Retired | Loop-control state inherited across scopes | shell evaluation scope ↔ loop ownership | A break in a loop guard escaped its loop and stopped later commands on the same line; functions inherited the caller's loop | #182 e34a3334 | fixed (accepted, lands after union) |
| Observed | Diagnostic suppression ↔ exit-status propagation | quiet-conditions notice ↔ $? | A normalise-to-1 mutant survived until the exit-7 controls were added | #133 02951e39 | guarded by tests |
| Retired | PTY prompt vs non-PTY prompt in one constant | PTY presentation ↔ non-PTY acceptance | Adding the paste mode switches fixed the PTY checks and broke the non-PTY ones | 4dfc560d | fixed (landed) |
| Observed | Enumerated log set ↔ new log producers | journal/logd ↔ image-integrity oracles | The journal added by 945a2582 rotates every boot; the 'loaded key changes nothing' check still listed only 4 old log files | absd-coord #191 served journal observation; 945a2582 | fix requested |
| Observed | Shared object inventory ↔ downstream effect filters | ssh_absd system_objects ↔ cports-matrix /var/log filters | cports-matrix.py:1002/1059 discarded unknown /var/log rows that the shared inventory deliberately kept | absd-coord #191 journal oracle sweep | being narrowed with the journal fix |
| Observed | Rust std ↔ runtime exports ↔ C header inventory | std patch bridge ↔ C kit header checker | The new __absd_std_sleep_ticks export was missing from the C header, which the C-kit consumer caught only after core built | absd-coord #176 C-kit header negative control | header fix requested |
| Observed | External child outcome ↔ init terminal and output framing | user/src/bin/init.rs run_external ↔ native apparatus checkers | A nonzero child makes init exit 99 without OUTPUT END; the frozen #180 checker modelled the child status as the boot status, so the run failed on the apparatus | absd-coord #180 child-outcome apparatus finding | apparatus repair (freeze04) |
| Observed | Ambient host Python packages ↔ transferred guest controller closure | offline host tests ↔ absd-noble container runtime | pexpect was present on the host but absent from the payload; preflight never imported the post-boot SSH observer, so the std ordinary01 run failed after boot | absd-coord #176 ordinary01 controller import finding | apparatus03: isolated-import preflight |
| Observed | Gate-local CPU/backend contract ↔ batch-wide QEMU override | hostile-test noncanonical expectation (TCG #PF, vector 14) ↔ callers that force KVM | Under KVM the hardware raises #GP (vector 13), so #180 bob02 failed an unrelated appended gate after all nine #180 controls passed | absd-coord #180 backend-contract finding; kernel docs/HOSTILE-USERSPACE.md | the suite stays under its own runner; per-gate backend declared |
| Observed | Command alias knowledge copied by hand | operator_image.ALIASES ↔ check-gate-arity.py:52 alias set ↔ provenance/config.toml commands bins | The Alibi candidate added `alibi` and its `why` alias; two gates broke because their copies were not updated | Alibi review 444fa5c7 | fix requested: derive from ALIASES |
| Observed | Apparatus prompt matchers ↔ product prompt constants | native observers ↔ ssh PROMPT/PTY_PROMPT and paste mode switches | The std ordinary02 observer anchored a plain prompt; the product emits CSI ?2004h. This is the second instance of the PTY/non-PTY prompt seam | absd-coord #176 ordinary02 prompt finding | the simplified observer imports the product constants |
| Observed | Tests that mock a call shape ↔ the product's actual process boundary | test_operator_packaging / test_logger_boot_binding mocked subprocess.run ↔ operator_image.kernel_iso moved to Popen (#173) | The mocks stopped intercepting, so the tests ran real make and failed (#191) | absd-coord #191 process-boundary fixture repair; fac7e4e7 | the fixtures are now real tiny Makefiles at the make boundary |
| Observed | Frozen driver source pin ↔ fixtures that need driver-local values | storage-fence frozen pin on ssh_absd.py ↔ test_e1000_rx's expected storage marker (a function-local f-string) | A shared accessor would change the pinned blob. The successor reads the local expression with ast/inspect instead, and fails loudly if the shape changes | absd-coord #191 frozen-driver fixture repair; 00b03c9f | uncut; a shared accessor waits for a deliberate frozen-pin successor |
| Observed | Fixture copy lists ↔ launcher import closure | check-uart-stdio.py hand list ↔ the launcher's actual local imports (operator_geometry added by the geometry merge) | #190: the supervisor bundle lacked operator_geometry.py | absd-coord #190 import-closure repair; f5d7a486 | derived from the existing local_imports resolver; identity closure checked before spawn |
| Observed | Session authority ↔ process lineage | sshd owns only the shell handle; shell-spawned commands survive forced teardown (absd.rs:29-38); the kernel reparents live children to init (sched.rs:1498-1510); SYS_KILL needs a direct-child handle | Config F1: a session admitted under a trial key leaves derived children that keep fsd write effect after rollback; the same gap applies to ordinary key removal | Root148 F1-AUTHORITY-FINDING b0edbd67 | interim: authority components are not trialable (fail-closed); the ownership correction awaits owner admission |
| Observed | Kernel ISO build helpers duplicated across launchers | operator_image.kernel_iso keeps a bounded build-output tail (#173) ↔ served-matrix.py:131-141 and ssh_absd.py:179-187 call the same build with stdout to DEVNULL | #181 throughput02's make exit 2 left its cause unobserved; a fix in one helper doesn't reach the others | #181 throughput02 (absd-coord #181) | uncut; candidate: route all three through kernel_iso (subtraction), on development latest after the preview |

## How lanes use it
When a review packet or diagnosis shows coupling between two responsibilities, add one line under "Seams noticed" in the packet. The steward copies it here. No separate document per seam, and no fix unless it is admitted on its own.

## Canonical home
This file is the canonical seams log in the platform repository. absd-coord #184 tracks its move from the steward workspace. Lanes report seams in existing review or diagnosis packets; the steward reconciles them here through normal repository changes.
