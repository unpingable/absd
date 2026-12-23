# Optional platform source set (#311)

An owner inspects one installed core command at a time. The host producer
accepts a platform Git revision, a SHA-256-pinned distribution release set,
its matching stock plan, and the command name. It checks the declared
platform revision, plan digest and release identity, and the
command's digest in the plan. Only platform-built commands from the existing
operator build inventory qualify. The owner keeps the resulting small
`BINDING.json` with trusted install records, separately from the source media.
It names the release, revision, installed path and digest, release-set and
plan digests, and the source `MANIFEST` digest. The tool hashes the explicitly
chosen installed file before reporting provenance or accepting the set.
Correspondence is declared by these custody records. It applies to the
opened file, with running incarnations and next-boot selection unobserved.

The optional `src-base` subset is a directory of regular files and a JSON
`MANIFEST` with ordered relative paths, SHA-256 digests, sizes, scope and
omissions. Its identity is the manifest SHA-256. It contains the committed
platform command and runtime sources, workspace manifests, licence materials
and selected recipe files. Browse closure is the listed bytes. Build closure
is partial since kernel, Utils, toolchains, staged dependencies and
additional recipe inputs remain external. The manifest references the
existing distribution source, notice and audit assets by name and digest.
The Preview 4 rehearsal used a release set, stock plan, compiler source record,
Rust library sources, notice archive and distribution audit.

Place the set under `src/releases/<release-set-sha256>/<manifest-sha256>/`
on owner-provided, stable read-only media. Pass its root with `--media`.
With that option omitted the tool looks under the presented `/src/releases`.
`info` gives the locator without requiring the media. `verify`, `list`,
`show` and `copy` all check the binding and every declared member. `show`
emits the checked bytes of one member. `copy` creates a fresh owner-chosen
workspace, checks the bytes it writes and writes `DERIVED.json` last with the
parent identities. Files are editable data in the copy. Interrupted copies
without a complete marker must be discarded or inspected before retrying.

Refuse missing or inconsistent custody records, wrong artifact or manifest
bytes, wrong release or revision, absent or altered members, unsafe paths,
symlinks in the set layout, and pre-existing destinations. Only manifest
members enter the tool's view. Inaccessible media produce a refusal, without
fallback to another revision or a network service. Trust rests with the
owner's binding and stable filesystem views. Source retrieval confers no
activation or qualification and adds no Preview 4 install or publication step.

Identity labels alone cannot establish which file was opened. Keep the
trusted binding independently and verify the bytes of the chosen file.

From the platform checkout, after the normal offline `scripts/stage-utils.sh`
and `scripts/stage-library.sh` prerequisites, build the tool with Cargo's
opt-in `--example source-set` using the standard staged ABSD target flags.
Provide its ELF and the trusted binding to the installed machine as local
files. The producer's `--help` lists the input paths and the required digest
pin. An example owner session with an already presented media root follows.

```sh
./source-set BINDING.json /bin/sha256sum info
./source-set BINDING.json /bin/sha256sum --media /mnt/source verify
./source-set BINDING.json /bin/sha256sum --media /mnt/source list
./source-set BINDING.json /bin/sha256sum --media /mnt/source show platform/src/bin/sha256sum.rs
./source-set BINDING.json /bin/sha256sum --media /mnt/source copy ./my-base
```
