# Format 3 workspace clean-shutdown state

Candidate for `workspace-clean-state-metadata`. The Format 2 workspace slice
continues to use its protected `/.absd-workspace` object. Slice 2 review found
that pathname checks missed recursive removal and could miss existing object
handles. Its Round 11 fix protects the object by identity and restricts writes
to the lifecycle. This proposal removes the object from that lifecycle.

## Record and compatibility

Use the existing Format 3 guard at region-relative block `F1+3 = 1027`,
sector `8216` (4 KiB blocks, 512-byte sectors). Its first sector holds the
canonical `absd-writable v2` record from `FORMAT3-RECOVERY.md`. The other seven
sectors stay zero. This block is reserved outside the tree, pool and allocation
maps, so it has no path, serial, or file handle. The record keeps its existing
filesystem ID, FNV-1a checksum and padding rules. `fresh` and `clean` name the
selected ACTIVE record's `(epoch, nonce)`. `dirty` carries a nonzero arm ID
issued for this entry. The independent launch witness must also admit the
selected head of this exact backing image. The guard attests to this volume's
lifecycle under the stated writer and device assumptions.

Assign an anchor `feat_incompat` bit `WORKSPACE` (candidate bit 0 at byte 96,
subject to allocation in the S0 format registry). Set it at creation in every
anchor and carry it through all claims and commits. Keep the Format 3 label,
structure revisions, guard encoding and resume-slot address. The workspace
entry requires the bit, and the system-volume entry refuses it. An older
Format 3 reader must refuse the unsupported selected feature, including on
read-only mount, with no fallback to an older head or Format 2. A valid but
conflicting workspace role among retained anchors is damage and refuses
writable entry. Test dispatch through the actual old readers. The feature is
created only on new images in this proposal.

Reusing the guard keeps one state and one ordering obligation per region. A
second marker would make entry reconcile two independently durable records.
Putting the state in the object tree would tie its transitions to allocation
and ordinary metadata commits.

**Format 2.** A dual-format release may serve a valid Format 2 workspace on
its existing path. A Format 3-only workspace request refuses Format 2 with an
offline conversion diagnostic. Format identification and structural validation
precede any write or blank-format decision. Foreign, mixed or damaged images
are refused. [Format 2 contract](FILESYSTEM.md).

**Conversion.** Read Format 2 offline under exclusive custody of the exact
image. Require a valid selection and a canonical clean legacy guard. Before
copying, authenticate the evidence from the trusted custodian and verify that
it applies to the current custody of this image. The evidence must bind the
exact source filesystem identity and selected head (or a digest of the
selected source image), attest to its protected workspace role and orderly
end, and establish retirement of that predecessor. Refuse dirty or damaged
sources and missing, mismatched, stale or unauthenticated evidence. A record
from before a subsequent writable admission is stale even if the bytes and
selected head still match. Refusal leaves the source untouched and publishes
no target. The operator can first recover and end the source under its own
Format 2 contract. Copy into a separate, private Format 3 workspace image with
fresh filesystem and object identities. Omit only the verified legacy root
guard. Preserve the approved namespace, file bytes and supported metadata,
and independently compare them with the source. A later user file with the
old name is ordinary data. Reuse the Format 3 export's validated creation
protocol. Sync the import and finish it as `fresh` naming the importer's own
claim. Publish the verified image, provenance and exact-head witness together
only after their durability checks. Record before and after source digests and
retain the source untouched. A cut leaves either a verifiable published set
or a target that launch refuses. The same rule applies to interrupted fresh
provisioning. Rollback, if admitted, reattaches the retained Format 2 source
with its compatible release and excludes writes made on the Format 3 copy.

## Writer lifecycle and recovery

1. **Assess.** The configured workspace is a distinct block grant. Assess via
   its read-only duplicate. Require the role, valid authoritative selection,
   an empty workspace resume slot, matched `fresh` or `clean`, and an admitted
   custody and witness profile for this device. `fresh` also needs a verified
   creation or export. Use a workspace-specific entry capability bound to
   the selected image and the held grant. Construct it at the trusted
   admission boundary from actual custody and launch facts. Keep #63's
   system-ledger `Previous::Ended` out of this path. A closed launch witness
   accounts for the exact image and predecessor lifetime. The workspace
   guard accounts for the completion of its on-volume work. Neither provides
   a device fence. Admit only a separately witnessed workspace on a trusted
   disposable-image route such as `s-r1-vm-witnessed`, with budget for both
   mounts if they share one FSD. Missing admission leaves `/home` unavailable.
2. **Arm.** The sole writable workspace owner in FSD revalidates that
   selection under custody after the E1 flush. At E2 the filesystem writes
   `dirty` and flushes before any repair or claim write, startup filesystem
   mutation, or writable `/home` publication. Preserve S0's remaining entry
   barriers and the activation profile's repair rules. In the unfenced
   qualification profile, damage requiring repair refuses. Complete entry
   through durable ACTIVE before FSD can dispatch requests to the workspace.
3. **End.** Stop admitting work, settle or refuse pending requests, retire
   every workspace mutation route including existing handles, and take the
   workspace out of the dispatcher. Every write that did run is included in
   the final filesystem sync. Wait for the commit, data flush and any required
   commit-witness step to succeed. The private filesystem finalizer consumes
   the healthy serving mount, checks its own dirty arm and empty resume slot,
   writes `clean` naming its own claim, and flushes. This is the last workspace
   write. Retire the writable grant after the flush. Report clean release
   once both steps succeed. The system finalizer has no workspace transition
   authority.

The offline formatter/importer and the live workspace lifecycle are the only
writers of this record. Provisioning may publish `fresh`; the entry path
sets `dirty`; the orderly finalizer clears it to `clean`. File, directory,
handle, and ordinary sync operations have no transition entry point. A dropped
or abandoned mount never runs a best-effort finalizer. A workspace clean end
also says nothing about whether the system disk's finalization succeeded.

**On restart.** Use the same read-only assessment with independent custody
and witness checks. Dirty, invalid or foreign guard, occupied resume slot,
unverified predecessor, or ambiguous selection makes configured `/home`
unavailable. It never routes writes to the system disk. This first candidate
allows read-only offline diagnosis and authorized extraction from valid
selections or named salvage candidates, with unverified content disclosed.
Read-only assessment and both extraction paths leave the input image
byte-identical and issue no writes or flushes to its device.
It offers no in-place dirty resume. Such a route would need separately
admitted workspace-bound retirement or fencing and replay-safe authorization.
Format 2's `recover-check` neither clears nor authorizes this Format 3 guard.

## Interruption contract (RUST-04)

The model in [POWER-LOSS.md](POWER-LOSS.md) allows any pre-flush unit version
to survive independently at 512-byte and 4 KiB alignment. A completed flush
covers all preceding completed writes. The separate process-death model
keeps acknowledged writes in order. Neither model supplies writer retirement,
real-device flush fidelity, or protection against raw access or whole-image
rollback. A torn guard is a separate damage control.

| Mode | Arm and publish | Quiesce and finish |
| --- | --- | --- |
| Ordinary error | A read or revalidation refusal leaves the namespace detached. E1–E7 I/O failure can leave a partial claim. Invalidate the candidate, release its grant and require fresh assessment. | A sync failure issues no clean write. A guard-write or final-flush error leaves durability unknown. Consume or poison the mount, retire its grant and report failure. |
| Panic with unwind | Inject lawful panics in host device calls after partial progress. No unpublished mount escapes or becomes usable. | No destructor writes clean or restores dispatch. A surviving host caller has no reusable writer from the failed transition. |
| Pending future cancellation | Inapplicable. Entry is synchronous and owns the unpublished candidate. | Inapplicable. Finalization is synchronous. Test interrupted FSD dispatch and process loss separately. |
| Early drop or forgotten guard | Drop after acquiring the grant or arming. Never publish on drop. Forgetting ownership may leak it. Custody excludes a second writer until retirement. | Dropping or forgetting after dispatch closes cannot reopen it, write clean or release the grant twice. Safety needs no destructor. |
| Process termination | Restart only after exact writer retirement. Before durable dirty, the old admitting guard can survive if no mutation was allowed. After durable dirty, a partial claim or fully serving cut refuses normal restart. | Before the clean write, see dirty. After its acknowledged write, process death may leave clean even before the reply. Check actual bytes and independent witness evidence. |
| Power loss | Before the dirty flush returns, old admitting state or dirty may survive. While no later workspace effects have run, either outcome is safe. Thereafter dirty survives until orderly finish. | Before the clean write, see dirty. Between that write and its flush, either state is legal. If clean survives, the final workspace sync was already durable. After the flush returns, clean must survive under the device law. |

## Evidence for implementation review

- **Role, authority and conversion.** Use golden bytes and the independent
  Format 3 reader. Exercise legacy clean export, dirty sources, role
  mismatch, old readers, corrupt or foreign guards, stale claims, and open
  or mismatched witnesses. Verify byte-identical conversion sources and
  interrupted export publication. Start with valid clean Format 2 source
  bytes and matching trusted evidence that permits publication. Keep the
  source bytes fixed and run separate cases with missing evidence, evidence
  naming the wrong selected head, an authentic record superseded by a later
  writable admission, and unauthenticated evidence. In each case require an
  explicit refusal and verify that no target was published. Each fixture
  must fail if the converter accepts the clean source on structural validity
  and guard bytes alone.
  Attempt old-name writes, truncate, rename and recursive removal through
  paths and preexisting handles. They may change ordinary files only. A
  marker-file-authority mutant must fail these cases.
- **Read-only effects.** Exercise successful assessment, assessment refusal,
  successful extraction from a valid selection, and successful extraction
  from a named salvage candidate. Check the expected verdict or extracted
  contents and disclosure of any unverified content. For each case compare
  the entire input image before and after for byte equality and require zero
  write and flush requests to its device in the recording trace.
  Inject a same-byte write and a flush in separate controls to check that the
  trace rejects device effects even when the input bytes still match.
- **Ordering and failure.** Extend the existing Format 3 recording-device
  and independent replay tests. Inject errors and lawful host unwinds before
  and after the read/reselect, every material E2–E7 write and barrier, dispatch
  publication, shutdown drain, final sync, clean write and its flush. Confirm
  the injection event and check restart bytes, surviving dispatch permissions,
  pending replies and grant ownership. Record the tested panic strategy.
  Sweep both power-loss unit sizes and the in-order process-death prefixes.
  Include a final sync with only in-place data writes and a queued write
  racing shutdown. An independent readback must find the exact expected data
  and metadata whenever clean is admissible. Omitted dirty or final barriers,
  early publication, a surviving write route, and clean-on-drop must each
  make the relevant control fail.
- **ABSD target and guest.** On an admitted pair, use disposable regular-file
  images and an independently inspected post-exit image. Exercise first boot,
  orderly reboot, abrupt loss after an acknowledged workspace sync, late
  client write at shutdown, and corrupt or wrong-role media. A named workspace
  refusal must reach the expected branch and leave the system `/home`
  untouched. Require the promised data and verdict. Fail on `ABSD PANIC`,
  `KERNEL FAULT vector=`, or unexpected workspace refusal or unclean markers
  in the complete serial and decoded worker streams. Process kill qualifies
  the lifecycle. Below-filesystem cut injection qualifies the modeled
  cache-loss decisions. Physical durability requires backend evidence of
  atomic-unit and flush guarantees.

## Design basis

- Format 3 S0 (`2026-11-12-format-3-s0.md`, §§2–5, 9), `FORMAT3-RECOVERY.md`,
  and activation platform `7bdf7ff3d` supply the guard slot, version rules,
  claim ordering and custody boundary. The workspace Round 11 result
  `0f640314b` supplies the object-authority finding. Its slice 2 `HOLES.md`
  and Larry `RESULT*.md` leave installed recovery row 46 open. The Round 21
  steward ruling bounds the runner guarantee to its private job root.
- `CORPUS-MAP.md` and `ISSUE-INDEX.md` route this to absd-coord #150 and three
  prior results. Lean `BoundedCalculi/ExecutionCustody.lean` distinguishes an
  attempted commit from its receipt, which is why a failed flush reply leaves
  an unknown outcome. Skunkworks' `antecedent-governed-authority-establishment`
  distinguishes exercising a capability from issuing one, which is why
  workspace write access conveys no transition authority. The Skunkworks
  `occurrence-aware-authority-semantic-completion` result distinguishes live
  support from equal historical payloads. Conversion accordingly checks the
  current custody lifecycle even when the image bytes match. The FreeBSD
  exact-retirement result shows how a new alias defeated partial closure,
  which is why shutdown must close all workspace mutation routes. These prior
  results inform the contract. Filesystem conformance needs the tests above.
