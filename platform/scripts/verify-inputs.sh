#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
toolchain=${ABSD_RUST_TOOLCHAIN:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu}
source_root=$toolchain/lib/rustlib/src/rust
. "$root/scripts/inputs.sh"
# The four workload sources are inputs of the full profile only
# (scripts/inputs.sh); the core profile neither needs nor checks them.
if [ "$ABSD_PROFILE" = full ]; then
    pulse=$(absd_source PULSE)
    ag=$(absd_source AG)
    nightshift=$(absd_source NIGHTSHIFT)
    nq=$(absd_source NQ)
fi

fail() {
    printf '%s\n' "verify-inputs: $*" >&2
    exit 1
}

producer_work=$(mktemp -d "${TMPDIR:-/tmp}/absd-producers.XXXXXX")

expect_file_hash() {
    expected=$1
    path=$2
    actual=$(sha256sum "$path") || { printf '%s\n' "$actual" >&2; exit 1; }
    actual=${actual%% *}
    test "$actual" = "$expected" || fail "unexpected SHA-256 for $path: $actual"
}

# The C port compiles this exact adaptation in its owned output tree.
expect_file_hash \
    b85fdc2268f9a6b1084311c225fb616767520fc7ce4203fc79563955dc86bd61 \
    "$root/patches/sqlite-3.54.0-clock.patch"

# A file only the extended integration programs read: checked in the full
# profile, where they are built.
expect_extended_file_hash() {
    if [ "$ABSD_PROFILE" = full ]; then
        expect_file_hash "$@"
    fi
}

expect_file_hash \
    bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6 \
    "$toolchain/bin/rustc"
expect_file_hash \
    841072d1d92f9e841d9ba5b0814182a0adf064acf4527cd120967b7bc49dcb66 \
    "$toolchain/bin/cargo"

compiler_identity=$(
    "$toolchain/bin/rustc" --version --verbose > "$producer_work/compiler-version" || exit 1
    identity_sum=$(sha256sum < "$producer_work/compiler-version") || exit 1
    printf '%s\n' "${identity_sum%% *}"
) || exit 1
test "$compiler_identity" = \
    4fdff2578428e9c5c08ddd7a0d3079c1a106b1cdaa46e73e46f7cd32b0fb9cad || \
    fail "compiler identity changed: $compiler_identity"
# Without the `os:` line, which describes the host, not Cargo (the binary
# itself is pinned by digest above).
cargo_identity=$(
    "$toolchain/bin/cargo" --version --verbose > "$producer_work/cargo-version" || exit 1
    grep -v '^os: ' "$producer_work/cargo-version" > "$producer_work/cargo-identity" || exit 1
    identity_sum=$(sha256sum < "$producer_work/cargo-identity") || exit 1
    printf '%s\n' "${identity_sum%% *}"
) || exit 1
test "$cargo_identity" = \
    59577842430d2b2a0a16ab80f6e10933ca064c09112b91b8ce0ddbdb747772ea || \
    fail "Cargo identity changed: $cargo_identity"

library_hash=$(
    cd "$source_root" || exit 1
    find library -type f -print0 > "$producer_work/files" || exit 1
    LC_ALL=C sort -z "$producer_work/files" > "$producer_work/sorted" || exit 1
    xargs -0 sha256sum < "$producer_work/sorted" > "$producer_work/digests" || exit 1
    tree_sum=$(sha256sum < "$producer_work/digests") || exit 1
    printf '%s\n' "${tree_sum%% *}"
) || exit 1
find "$source_root/library" -type f > "$producer_work/files" || exit 1
library_files=$(wc -l < "$producer_work/files")
find "$source_root/library" -type f -printf '%s\n' > "$producer_work/bytes" || exit 1
library_bytes=$(awk '{total += $1} END {print total}' < "$producer_work/bytes")
find "$source_root/library" -type l > "$producer_work/symlinks" || exit 1
library_symlinks=$(wc -l < "$producer_work/symlinks")
test "$library_hash" = \
    fcb80715180e5a9cc3179b032d2df540bfadb7a3ea35b04f02d4d97e5aafda3b || \
    fail "rust-src library snapshot changed: $library_hash"
test "$library_files" -eq 2236 || fail "rust-src file count changed: $library_files"
test "$library_bytes" -eq 45837761 || fail "rust-src byte count changed: $library_bytes"
test "$library_symlinks" -eq 0 || fail "rust-src gained symlinks: $library_symlinks"

# The snapshot's upstream identity: the published rust-src 1.95.0 component
# (the rustup channel manifest of 2026-04-16 names it), whose
# library/ tree is byte-identical to the installed one (README.md). With
# ABSD_RUST_SRC_TARBALL naming a downloaded copy, check its digest and that
# its library/ has the same fingerprint.
rust_src_url=https://static.rust-lang.org/dist/2026-04-16/rust-src-1.95.0.tar.xz
rust_src_sha256=67b09138c8db96afc4bbfc69ea771ac9a091fd777698acb43f6dfd9fb7dea363
rust_src_commit=59807616e1fa2540724bfbac14d7976d7e4a3860
rust_src_tarball=not-checked
if [ -n "${ABSD_RUST_SRC_TARBALL:-}" ]; then
    test -f "$ABSD_RUST_SRC_TARBALL" || fail "ABSD_RUST_SRC_TARBALL is not a file: $ABSD_RUST_SRC_TARBALL"
    expect_file_hash "$rust_src_sha256" "$ABSD_RUST_SRC_TARBALL"
    tarball_tree=$(mktemp -d)
    tar -C "$tarball_tree" -xJf "$ABSD_RUST_SRC_TARBALL" \
        rust-src-1.95.0/rust-src/lib/rustlib/src/rust/library
    tarball_hash=$(
        cd "$tarball_tree/rust-src-1.95.0/rust-src/lib/rustlib/src/rust" || exit 1
        find library -type f -print0 > "$producer_work/files" || exit 1
        LC_ALL=C sort -z "$producer_work/files" > "$producer_work/sorted" || exit 1
        xargs -0 sha256sum < "$producer_work/sorted" > "$producer_work/digests" || exit 1
        tree_sum=$(sha256sum < "$producer_work/digests") || exit 1
        printf '%s\n' "${tree_sum%% *}"
    ) || exit 1
    rm -rf "$tarball_tree"
    test "$tarball_hash" = "$library_hash" || \
        fail "the rust-src tarball's library differs from the installed snapshot: $tarball_hash"
    rust_src_tarball=verified
fi

expect_file_hash \
    be7d41f5590d0ec49b684e892399a0496ba6623b414d5171288f99184063fee3 \
    "$root/patches/rust-1.95.0-absd-std.patch"
expect_extended_file_hash \
    c43c6822901c0ef4a00dfd63c9849f1f35e0bce69587c824a881f53843a53536 \
    "$root/patches/ag-store-absd.patch"
expect_file_hash \
    1ef64200d3d3b6f52b660924993c87eeb0ed9b79c3614e7721dac6e8fc06d21a \
    "$root/targets/x86_64-unknown-absd.json"
expect_file_hash \
    613711718ccfde37a42451c3057b67fe6c629d49c03cbc5792d452b4af177b4b \
    "$root/.cargo/config.toml"
expect_file_hash \
    0558296e4ed45bb5abf111de1dad31dd9874926ce12c21d2b5f6e09b5a8a0faa \
    "$root/user-linker.ld"
expect_file_hash \
    83fd1ca8556bee103e4f5f8422693aad445a57574b1192d887831036722d1946 \
    "$root/scripts/rustc-staged.sh"
expect_file_hash \
    b29552b9c942eb577c21a2260161bb011b985158b20c983950ee7bc24ed48aba \
    "$root/scripts/rustc-getrandom.py"
expect_file_hash \
    ec8167b113f25659f879487cd5d7bef7edfdbba81386fc2a72d01808d320cf9e \
    "$root/pins/library.Cargo.lock"
expect_extended_file_hash \
    78f99a2acacee3799c82d3406af9ae60997ec0b6620191f6e57a77ba53197973 \
    "$root/patches/nightshiftd-absd.patch"
expect_extended_file_hash \
    5aa51d94e9f2bd22f3261672e27bcad4d7f76321e99f3b15e03cba0cac6876c1 \
    "$root/pins/nightshift-absd.Cargo.lock"
expect_extended_file_hash \
    494a3d3534b0fe147985bc8898cfd0c4b2dc40367451d894133e7423f503ddfb \
    "$root/patches/pulse-nq-load-support-absd.patch"
expect_extended_file_hash \
    883aad472dc7d5edaaf2db341f8c1dae4557b84a5d274af8299101786ef92f4d \
    "$root/pins/pulse-absd.Cargo.lock"
expect_extended_file_hash \
    f86c342f850847160e006e9c06e63fbcca0b39b134301a6cf1838dc5b8c68e02 \
    "$root/patches/pulse-absd-frame-pressure.patch"
expect_extended_file_hash \
    bb7289929b6d193a567ac9267d26da1eaa19a035ef70155ad30f9990aea5ce3b \
    "$root/pins/pulse-observe-absd.Cargo.lock"
expect_extended_file_hash \
    9e458f47fc169d524e882331f6d99da3a2547716b03bb2cc768518fc37adde96 \
    "$root/observe/question.v1.json"
expect_extended_file_hash \
    f3c4e78e58ee3cacfbe0a7b1d7cd0ddae59f130c90f4d4898c40ba41a2bf9080 \
    "$root/observe/profile.v1.json"
expect_extended_file_hash \
    731ab8476e9c6dad3a25f11a395a6445c5619721d59143b3ea697ae5d388d095 \
    "$root/observe/threshold-policy.v1.json"
expect_extended_file_hash \
    e834aaec96c3da15ccfb455a8d2348622438c8f4f0c6d7fe66a0695b96daee11 \
    "$root/tools/pulse-frame-pressure-reference/Cargo.lock"
expect_extended_file_hash \
    bcae9ca1142b8066c434002da2c057a4a2149377ced9c0ad03904d5372300cb6 \
    "$root/tools/pulse-support-reference/Cargo.lock"
expect_extended_file_hash \
    b0b88227b18cf377544325f44c13a71aed1b32e92180d33ea332349e64dc4ef2 \
    "$root/patches/nq-absd.patch"
expect_extended_file_hash \
    946812dd976d2c4e36400e1cc46d930359a23a4e3d0e3e665923aa8748490b7c \
    "$root/nq/Cargo.toml"
expect_extended_file_hash \
    df4ea32bf9877f4d708dcd92a91ced1253b2ccdbc4a400865af1737364671a15 \
    "$root/pins/nq-absd.Cargo.lock"
expect_extended_file_hash \
    6e5258b6df38e2ecb55053c2a32ef41363452a838ace4b87b3d243b6ecf74f52 \
    "$root/patches/ag-loopctl-absd.patch"
expect_extended_file_hash \
    284a0b6aa50f2a43c52d01dad9778420f50adda90eeb0e174d67863342c39f29 \
    "$root/patches/ring-absd.patch"
expect_extended_file_hash \
    9f3cf7a163227f21e2bb19c13d4744920ba26d7c1a6034701d33b16a2148eaf2 \
    "$root/ag/Cargo.toml"
expect_extended_file_hash \
    e1c4729f46ae1571820692ad7d1d514e6200e017b35dafec905688ea0182626e \
    "$root/pins/ag-absd.Cargo.lock"
expect_file_hash \
    416a23ae3510b93a3fa03cbbbcbafe8bab8d44cae2981cf7280c9bd6d28a56ea \
    "$root/Cargo.toml"
expect_extended_file_hash \
    cc4031ce4300fa67b40087b177ca997e573a86ae5fa3f4515bb2f7318c6ca763 \
    "$root/integration/Cargo.toml"
expect_extended_file_hash \
    20ba0e50941fab08fcd7cf49a48292222458cf11290c041984f4d6cf81e05eac \
    "$root/integration/Cargo.lock"
expect_file_hash \
    324e48989a8f05f97574bef621ade0295b9ae7b3f8ef23596f2b19744752a2de \
    "$root/Cargo.lock"

vendor_hash=$(
    cd "$root" || exit 1
    find vendor/rustc-literal-escaper vendor/ctrlc-stub vendor/tempfile vendor/nix-absd vendor/conch-parser vendor/shell-glob -type f -print0 > "$producer_work/files" || exit 1
    LC_ALL=C sort -z "$producer_work/files" > "$producer_work/sorted" || exit 1
    xargs -0 sha256sum < "$producer_work/sorted" > "$producer_work/digests" || exit 1
    tree_sum=$(sha256sum < "$producer_work/digests") || exit 1
    printf '%s\n' "${tree_sum%% *}"
) || exit 1
test "$vendor_hash" = \
    8eda7fd8b024b8eb768926e583ecfc5440c057967d39444f0c8a4681241e9faf || \
    fail "vendored crates changed: $vendor_hash"

target_spec=$(
    RUSTC_BOOTSTRAP=1 RUST_TARGET_PATH="$root/targets" \
        "$toolchain/bin/rustc" -Zunstable-options \
        --target x86_64-unknown-absd --print target-spec-json > "$producer_work/target_spec" || exit 1
    target_sum=$(sha256sum < "$producer_work/target_spec") || exit 1
    printf '%s\n' "${target_sum%% *}"
) || exit 1
test "$target_spec" = \
    ea944f585aa5b5222c6a3918c43b2538f50293df3622c23b611a9a7a870f13a2 || \
    fail "normalized target specification changed: $target_spec"
target_cfg=$(
    RUSTC_BOOTSTRAP=1 RUST_TARGET_PATH="$root/targets" \
        "$toolchain/bin/rustc" -Zunstable-options \
        --target x86_64-unknown-absd --print cfg > "$producer_work/target_cfg" || exit 1
    LC_ALL=C sort "$producer_work/target_cfg" > "$producer_work/target_cfg.sorted" || exit 1
    target_sum=$(sha256sum < "$producer_work/target_cfg.sorted") || exit 1
    printf '%s\n' "${target_sum%% *}"
) || exit 1
test "$target_cfg" = \
    df627bdcf32fd0d272e744b68a17686ef062003ab6bd3a3eb910441dfdb7842c || \
    fail "target cfg changed: $target_cfg"

if [ "$ABSD_PROFILE" = full ]; then
# A workload input is a Git checkout, checked by commit, or a snapshot (a
# plain directory, as in a source distribution), checked by the Git tree
# identity of its files against the pinned commit's tree (scripts/inputs.sh).
pulse_tree=b3f746c4e16b5303d0fd7bf98b327bfa14382951
ag_tree=3c44f564e2be9add17224954f6e5bb45ccdec84c
if absd_is_checkout "$pulse"; then
    input_git=$(git -C "$pulse" rev-parse --is-inside-work-tree 2>/dev/null) || return 1
    test "$input_git" = true || \
        fail "Pulse source is absent: $pulse"
    input_git=$(git -C "$pulse" rev-parse HEAD) || return 1
    test "$input_git" = \
        81c2354674990679f43be4f207349ff1b2429bc7 || fail "Pulse commit changed"
    input_git=$(git -C "$pulse" rev-parse HEAD^{tree}) || return 1
    test "$input_git" = "$pulse_tree" || fail "Pulse commit tree changed"
    input_git=$(git -C "$pulse" status --porcelain --untracked-files=all) || return 1
    test -z "$input_git" || \
        fail "Pulse source is not clean"
    pulse_input=checkout
else
    absd_check_snapshot Pulse "$pulse" "$pulse_tree" || fail "Pulse snapshot changed"
    pulse_input=snapshot
fi

if absd_is_checkout "$ag"; then
    input_git=$(git -C "$ag" rev-parse --is-inside-work-tree 2>/dev/null) || return 1
    test "$input_git" = true || \
        fail "AG source is absent: $ag"
    input_git=$(git -C "$ag" rev-parse HEAD) || return 1
    test "$input_git" = \
        21c8da079f2465a2466c54431cc315699fc57cbe || fail "AG commit changed"
    input_git=$(git -C "$ag" rev-parse HEAD^{tree}) || return 1
    test "$input_git" = "$ag_tree" || fail "AG commit tree changed"
    input_git=$(git -C "$ag" status --porcelain --untracked-files=all) || return 1
    test -z "$input_git" || \
        fail "AG source is not clean"
    ag_input=checkout
else
    absd_check_snapshot AG "$ag" "$ag_tree" || fail "AG snapshot changed"
    ag_input=snapshot
fi
expect_file_hash \
    5807228823ca7b2b89610a24ca0a7a2db29253b5f34a0b73600b2873d8b64c88 \
    "$pulse/traces/demo.jsonl"
expect_file_hash \
    17fa6e9d9cc975a700b34013672eba457efe1365d52451a2cd55e43ad88f6ba4 \
    "$pulse/artifacts/demo-report.json"
expect_file_hash \
    d34b73bd78e73afe1402228258fec6ee7cb850a91bcd899ec072b32647ea2356 \
    "$pulse/Cargo.lock"

# Nightshift is read only through `git archive` of its pinned commit, so the
# primary checkout may be dirty; the commit's tree is what is pinned.
nightshift_tree=bd7afe042251fc4f007413871589a01d26e0583f
if absd_is_checkout "$nightshift"; then
    input_git=$(git -C "$nightshift" rev-parse e2675dd854dbfe633bf14456595d722e88bf92bc^{tree}) || return 1
    test "$input_git" = \
        bd7afe042251fc4f007413871589a01d26e0583f || fail "Nightshift commit tree changed"
    nightshift_input=checkout
else
    absd_check_snapshot Nightshift "$nightshift" "$nightshift_tree" || fail "Nightshift snapshot changed"
    nightshift_input=snapshot
fi
test "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["fixture_id"])' \
    "$root/fixtures/nightshift/manifest.json")" = \
    sha256:94ffea09d750078455638ab8dde2ac086b3ce6d735d4fcb8d37ee93bb7e76661 || \
    fail "Nightshift fixture identity changed"
# The writer's posture-only request (the fixture's cycle request without
# its proposal, resealed) is not bound by the manifest; pin it here.
expect_file_hash \
    ec2e6708a91e32bda568a41686a31d41d47a79bdcf2135e96584950fee489390 \
    "$root/fixtures/nightshift/posture-request.json"

test "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["fixture_id"])' \
    "$root/fixtures/pulse/manifest.json")" = \
    sha256:a2b6c183c0ea2b7ac76c6fe9aa90583975a1562bf6ec9675fe44d5b075ae4ab1 || \
    fail "Pulse support fixture identity changed"

# NQ-NG likewise: `git archive` of the pinned commit, whose tree is pinned.
nq_tree=13c0b6b36ec26b941adc586088275df248360492
if absd_is_checkout "$nq"; then
    input_git=$(git -C "$nq" rev-parse 80574417f0188afd37992db7ac764a6f0f72ff62^{tree}) || return 1
    test "$input_git" = \
        13c0b6b36ec26b941adc586088275df248360492 || fail "NQ-NG commit tree changed"
    nq_input=checkout
else
    absd_check_snapshot NQ-NG "$nq" "$nq_tree" || fail "NQ-NG snapshot changed"
    nq_input=snapshot
fi
expect_file_hash \
    c128c045cd70140591392d743b7ef86bff00d11eace2a898dc59ff8cad2cf00c \
    "$root/fixtures/nq/manifest.json"

# The AG native path's Linux reference (make-reference-fixture.sh's run
# i-fresh-ag; the manifest binds every file and the Linux binaries).
expect_file_hash \
    321f3f9b61159f8a9618df0ef59bf36b7ec68f3d00d0b7d1f09fa600fe4220d9 \
    "$root/fixtures/ag-native/manifest.json"
else
    pulse_input=not-checked ag_input=not-checked nightshift_input=not-checked nq_input=not-checked
fi

# The contract and native engine declare the optional and test-only reference inputs.
expect_file_hash \
    626519ecbbc458e8da08f8d39d8d6165833c9effc0d5b4f13d7d81b0980ea3d7 \
    "$root/net/Cargo.toml"
expect_file_hash \
    34e70145c9f2753d49bb94ca7fd3a183eac8ed6d8100dceadef95a121137c24f \
    "$root/netstack/Cargo.toml"
# ripgrep's grep-cli stdin patch, applied by scripts/build-ports.sh (which
# also checks the archive against the pinned lock's checksum).
expect_file_hash \
    9efa1ae3adeec5b5423660251479c649f99116b90f44c1c68c0e04ab26f7ba31 \
    "$root/patches/grep-cli-0.1.12-absd-stdin.patch"

# The SSH server: its own workspace and lock, and the sunset patch (the
# sunset archive itself is checked against its crates.io checksum by
# scripts/stage-ssh.sh).
expect_file_hash \
    370a2f637fbecf5963f39c7d6db455708319276afd3b8b4671a278399818f0f5 \
    "$root/patches/sunset-server-channel.patch"
expect_file_hash \
    a2f5d64fadbd3caf06d27d9721e66ae0c8a2d496f37b722b24f4f12bda5742ad \
    "$root/patches/sunset-terminal-metadata.patch"
expect_file_hash \
    61dc1293361186d564a6a49d07e7ea4379b2c9e72061b9d4cf9181c59c1f7746 \
    "$root/patches/sunset-pubkey-signature.patch"
expect_file_hash \
    ce9610aafca12e4811f10ec0a90efe53f48cd564a7cc933adf9c6b005987d3aa \
    "$root/ssh/Cargo.toml"
expect_file_hash \
    8bf34692013937db81ee962969f1b8f0858bfbd279c02c06bba144421840d043 \
    "$root/ssh/Cargo.lock"
# The workspace's two other members that declare registry dependencies:
# their feature selections (absd-ssh-keys names sunset's) unify into the
# programs this workspace builds without changing the lock, so they are
# pinned like ssh/Cargo.toml. (absd-terminal is its own dependency-free
# workspace: any dependency it gains changes ssh/Cargo.lock.)
expect_file_hash \
    50469457e761531a3b7d7ee5c8ce51752266186d2f8872455f883d1b104dc58d \
    "$root/ssh/keys/Cargo.toml"
expect_file_hash \
    4829af018056b2a25b038f1aff43f35722d6bb32caffa78675333a2801d0be06 \
    "$root/ssh/enroll/Cargo.toml"
# Feature selections in the storage and runtime manifests are part of the
# image contract as well as its dependency graph.
expect_file_hash \
    9baf8ce2959d5d34df2e55c222bf8eb03a3b3a50e05b08419bd8a76085274ace \
    "$root/fsd/Cargo.toml"
expect_file_hash \
    70fc85c57565b18876ce53fea04a9efc40376338ce054c3b06a17f6252f36281 \
    "$root/runtime/Cargo.toml"
# The transport-neutral core and the worker have separate locks: neither is
# allowed to change silently with the SSH frontend's dependency selection.
expect_file_hash \
    00717aff1ced03aefde905bd149bf9f2cf51df0be22af02d66f53a3e3ac99dee \
    "$root/served-core/Cargo.toml"
expect_file_hash \
    e79db0b75992cb23527b8567c2193072f7ac9e92f0facd82dabb5b3b43ecb563 \
    "$root/served-core/Cargo.lock"
expect_file_hash \
    a9c9ad689e6014a458c44ed0798e585db8f69b2e4becc858ad6961ecab9a5907 \
    "$root/served/Cargo.toml"
expect_file_hash \
    aa9ddd50d8e370f510a5ad218d2a018eb7ce6e735afd0c87cb77ffe4107830ec \
    "$root/served/Cargo.lock"

# The TLS applications share the reviewed TLS lock. Its one package beyond
# the TLS union is webpki-roots, https-fetch's root store (tls/src/roots.rs).
expect_file_hash \
    137d15c1a619d5bec427d6d0bf6e0c8afe8380221b1b64e44b35c3044bc54b69 \
    "$root/tls/Cargo.toml"
expect_file_hash \
    3f28208aabb2d6d034a5bfba5b664101bd707bcce4b9b5334c66a0c15e664106 \
    "$root/tls/Cargo.lock"

# The source-portability probe: its program list (registry archives are
# checked against these crates.io checksums by scripts/stage-compat.sh) and
# the pinned ABSD locks.
compat_hash=$(
    cd "$root" || exit 1
    find compat/programs.tsv pins/compat -type f -print0 > "$producer_work/files" || exit 1
    LC_ALL=C sort -z "$producer_work/files" > "$producer_work/sorted" || exit 1
    xargs -0 sha256sum < "$producer_work/sorted" > "$producer_work/digests" || exit 1
    tree_sum=$(sha256sum < "$producer_work/digests") || exit 1
    printf '%s\n' "${tree_sum%% *}"
) || exit 1
test "$compat_hash" = \
    0f06ae43a8682fc846fa68870b9cf8a49aa37bc407e5f17c628797aa1ab566a1 || \
    fail "compat programs or locks changed: $compat_hash"

# The manual's renderer (scripts/render-man.sh): GNU groff 1.23.0 from
# Debian's groff-base 1.23.0-3build2. The binaries, the whole macro and
# font tree, and the site-local macro files mdoc reads are pinned, so a
# rendered page is a function of its mdoc source.
groff_version=$(env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/groff --version) || { printf '%s\n' "$groff_version" >&2; exit 1; }
groff_version=$(printf '%s\n' "$groff_version" | sed -n 1p)
test "$groff_version" = "GNU groff version 1.23.0" || fail "groff version changed: $groff_version"
expect_file_hash \
    186e3a7f85c766fe2ecb7e9504f89d4d3b21fe6a84217a31e814c0c2e67cd72f \
    /usr/bin/groff
expect_file_hash \
    5da9f7722e3a40cf56a2bcfd0d83f83925063c01bc42d4f7d6ea54201d6b0a4c \
    /usr/bin/troff
expect_file_hash \
    a7751409bd40e43bfe9dddef4758436c56a4357fbe315b856ea0bd1c70d54ac6 \
    /usr/bin/grotty
expect_file_hash \
    b6d2cd92375db94039424ba024c135660ec5512aa5b6b8418a2d63744a03c78d \
    /etc/groff/man.local
expect_file_hash \
    925e3cc819f9a4e9fdcf44fac993184bef3be2e6d33a9a6104640e51dd75239a \
    /etc/groff/mdoc.local
groff_tree=$(
    cd /usr/share/groff/1.23.0 || exit 1
    find . -type f -print0 > "$producer_work/files" || exit 1
    LC_ALL=C sort -z "$producer_work/files" > "$producer_work/sorted" || exit 1
    xargs -0 sha256sum < "$producer_work/sorted" > "$producer_work/digests" || exit 1
    tree_sum=$(sha256sum < "$producer_work/digests") || exit 1
    printf '%s\n' "${tree_sum%% *}"
) || exit 1
test "$groff_tree" = \
    78d3c916205f76a4bd1169d7a65a0ac8be8f9518178e67b9e0474a6634857cc0 || \
    fail "groff macro and font tree changed: $groff_tree"

rm -rf "$producer_work"
printf '%s\n' "ABSD RUST INPUTS OK profile=$ABSD_PROFILE rust_src=$rust_src_url sha256=$rust_src_sha256 commit=$rust_src_commit library=$library_hash tarball=$rust_src_tarball pulse=$pulse_input ag=$ag_input nightshift=$nightshift_input nq=$nq_input"
