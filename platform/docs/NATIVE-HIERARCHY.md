# Native filesystem hierarchy v0

The provisional path table is in [hier(7)](../man/hier.7). This is a
presentation convention. A view exposes the paths its owner selects and
the process's grants allow. The backing layout and the actual attachment,
launch and recovery mechanisms stay with their existing owners.

Status: provisional. Only the paths hier(7) lists as implemented are
presented by the stock image. The continuity, replacement and restoration
sections state intended rules for existing mechanisms. They describe no
shipped procedure.

| Dimension | Decision |
| --- | --- |
| Artifact identity and storage | A release or package has an identity independent of its pathname. Physical stores and recovery paths are private implementation details. |
| Namespace presentation | A view maps names to selected subtrees, objects or exports. The same spelling in two views can name different resources. |
| Profile selection and binding | A selection chooses eligible artifacts and compatible providers for a future binding. Apply it at the boundary its mechanism defines and retain coherence for existing bindings. |
| Process authority | Admission and resource grants determine what the incarnation can actually launch, read or modify. Path spelling and PATH precedence carry no authority. |

## Current implementation and intended projections

The served boot binds the release once and projects `/bin` and `/share`
from that release. Ordinary channels cannot address the underlying
release tree. The stock operator image carries persistent site
configuration, a workspace, service logs and session scratch. The
filesystem reference describes the actual channel and mount grants.
See [release identity and binding](../README.md#storage-for-ssh-sessions-the-file-server-absd-fsd),
[release records](RELEASE.md), and [filesystem channels](FILESYSTEM.md#file-server).

`/share/gnu/bin` is the #296 guest staging path. It is demonstrated in
development and the stock image does not carry it. `/env/gnu/bin` is
the planned independently selected projection. Keeping the staging
path makes the guest fixture usable while package/profile composition
matures. A reserved path in the manual makes no claim that it is
presented by the stock image. `/var/state` is the file server's private
recovery state and is not presented to sessions.

## Continuity and forensic identity

A running process and its coherent session composition retain their
bindings until their lifetime ends or an authorized transition specifies
the changed scope. A test of continuity must exercise a new launch from
the old session as well as any process already running there. If the base
release is boot-bound, record that boundary and test live optional
selection separately where the mechanism provides it. Resolve collisions deterministically
within the selected profile or refuse them. Keep native administrative
commands reachable.

For material effects or refusals that the platform claims to attribute,
record the actor incarnation, presented view and binding, resolved
artifact, object or export where relevant, and grant generation. A
pathname alone cannot disambiguate two attachments. Use existing
process, file-server and attachment records. Report missing identity
as missing evidence.

## Replacement and restoration

Base code and resources, optional software, site configuration and
durable service data have independent owners and lifetimes. Preserve
state across replacement. A successor uses it only when format
compatibility and current grants permit access. Refuse or quarantine
incompatible state pending an authorized migration.

Restore a warranted combination of release, providers, config and
state, current authority, and outstanding-effect history. Preserve
recovery obligations even when they sit outside the restored unit.
Rebuild caches and transient runtime data from current inputs.
Re-establish attachments with current grants and export generations.
Rolling back executable selection does not undo effects or data
migrations. These rules describe boundaries for existing mechanisms,
with no new on-disk format or restore service.
