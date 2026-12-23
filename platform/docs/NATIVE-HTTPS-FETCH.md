# Fetch a file over HTTPS

`https-fetch` accepts an HTTPS URL and a fresh local output filename
in an ABSD shell. It uses the same application network grant that
the shell gives other commands through the `net` prefix.
It is a bounded client that a user runs for one file. It is not a
general URL client, a background service or an updater.

```sh
net https-fetch https://sources.example/project/source.tar.gz source.tar.gz
```

On a newly installed machine this works with nothing provisioned: the
[interactive default policy](../man/net-access.conf.5) grants an
operator's sessions port 443 of any public name, and the client checks
the server's certificate against a root store compiled into it. Fetching
a public file that way, and the refusals below, were demonstrated in
development under QEMU. No release claim is made for them.

## Authority and trust

Two separate things have to hold.

The network grant comes from the session. The shell's `net` prefix hands
the command one request channel, and sshd decides the lookup and the
connection under `net-access`. A command started without `net`, a
service, or a boot component has no channel and is refused before any
packet. `config show net-access` shows the policy; applying one that no
longer allows the destination revokes it. Revocation ends a fetch in
flight, which then publishes nothing, and refuses new ones. It cannot
undo bytes already sent or received.

Trust comes from the machine's `/etc`, which sessions cannot write, as
sshd states it. `net https-fetch --trust` prints which case is in force.

| `/etc` holds | Certificates accepted |
| --- | --- |
| neither `https-fetch.conf` nor `https-issuer.der` | a chain to the built-in root store, for the URL's host name |
| `https-fetch.conf` and `https-issuer.der` | one issued directly by the pinned issuer, for a listed server |
| a profile that does not parse, or an issuer without a profile | none: every fetch is refused |
| something else than the command itself sees | none: `TRUST_MISMATCH`, every fetch is refused |

A pinned profile is never widened by the root store, and a failed
profile does not fall back to it.

The file server answers "not found" for a path outside a command's
filesystem view, the same answer an absent file gets, and it does so by
design. A command started with `nofs`, by a launcher whose mounts leave
out `/etc`, or with a mount below `/etc` (under which `/etc` is a
listable, empty directory) therefore cannot tell a hidden profile from
no profile, and no check inside the command can.

So the mode is stated by the party that is not subject to the command's
view. On its request channel the client sends a `TRUST` request
(`net/src/appnet.rs`, statement version 1). sshd answers from its own
`/etc`: root store when neither file exists, or pinned with the SHA-256
of the profile file and of the issuer file. It gives no statement when
only one file exists or a read fails for any reason other than absence.
The client compares that with what it read itself and proceeds only on
an exact match:

| sshd states | the command sees | result |
| --- | --- | --- |
| root store | no profile | root store |
| pinned, digests D | a profile with digests D | pinned issuer |
| pinned | no profile | refused, `TRUST_MISMATCH` |
| root store | a profile | refused, `TRUST_MISMATCH` |
| pinned, digests D | a profile with other digests | refused, `TRUST_MISMATCH` |
| nothing (an older sshd, or undecided) | anything | refused, `TRUST_NOT_STATED` |

The statement is as trustworthy as the channel the command was started
with. It carries no nonce or signature: it is bound by position, as the
one reply to the one request after sshd's HELLO on a pipe whose replying
end only sshd holds when the shell's `net` prefix set it up. That is
adequate for commands a session starts. It is not authentication against
a hostile parent: a process can hand a child channels of its own and
answer `TRUST` itself. Such a parent already holds the network channel
and could run any client, so it gains no authority, but the client then
reports the parent's word. sshd answers once per scope and reads `/etc`
only for a well-formed request.

The statement grants nothing and does not depend on the policy. It is
version 1; a different layout takes a new number, an sshd that does not
know the request refuses it, and a client never assumes a mode. The
`nofs` case was demonstrated in a guest on both kinds of image. Mounts
that omit `/etc` or sit below it reach the same comparison and are host
tests of it; no guest run starts such a child.

An upgrade to a version with the root store changes one case: a machine
whose own policy already allows a host on port 443 and which has no
profile could not complete an HTTPS fetch before and now can, through the
root store. No policy changes. An installation that has a profile keeps
it, and one whose policy grants nothing still fetches nothing.

`/etc/https-issuer.der` is also the issuer of the opt-in
`https-document`. An image that provisions it for that command alone
therefore leaves `https-fetch` refusing, as it did before the root store
existed; add a profile to use `https-fetch` there.

### The built-in root store

The store is `webpki-roots` 1.0.12: the root certificates Mozilla
includes for web sites, as published by the Common CA Database (CCADB)
and packaged by the rustls project. The data is used under the CCADB
Data Usage Terms (Community Data License Agreement - Permissive 2.0),
whose text travels with the image notices. Mozilla's own `certdata.txt`
is not used.

The store is compiled into the executable as trust anchors. The crate
archive checksum is recorded in `tls/Cargo.lock` and `tls/PIN.json`.
When the client selects the built-in store, it checks the anchor count
and digest in `tls/src/roots.rs` and refuses on a difference. The image
manifest records the digest of the installed executable.

### Who can change the store, and how

Nothing on a running machine can. The anchors are constants in the
executable, `/bin` is read-only to sessions, and the client reads no
anchor from `/etc`, the environment, an argument or the network. A
session, a service, a configuration generation and the pinned-issuer
files all leave the store as it is; the only runtime choice is the one
above, between the whole built-in store and one pinned issuer, and sshd
states it. An operator who distrusts an authority in the store has two
means today: pin an issuer, or narrow `net-access` to the hosts that are
needed. There is no per-anchor removal.

The store changes with a reviewed Platform change and a new executable.
For a future update, prepare the candidate in a clean Platform checkout.

1. Record the selected `webpki-roots` archive URL and SHA-256, the rustls
   upstream repository and commit, and the CCADB source report for the
   Mozilla Websites trust bit. Hash the actual `.crate` with `sha256sum`
   and check its `.cargo_vcs_info.json` against the recorded commit.
   Set the exact version (`=VERSION`) in [tls/Cargo.toml](../tls/Cargo.toml),
   resolve [tls/Cargo.lock](../tls/Cargo.lock) for it, and match the version,
   registry checksum, licence and metadata URL in [tls/PIN.json](../tls/PIN.json)
   to that archive. Review the lock diff and refresh the two TLS file
   hashes in [verify-inputs.sh](../scripts/verify-inputs.sh), which the
   prepared build uses to check the manifest and lock.
2. Update `SOURCE`, `COUNT` and `SHA256` in [roots.rs](../tls/src/roots.rs).
   Use the host command below with the candidate crate. When the old
   count or digest differs, the assertion shows the actual tuple on the
   left. The digest covers the ordered anchors, including their subject,
   public key and optional name constraints. Rerun with the reviewed
   tuple and require the tests to pass.
3. Obtain a new owner licence decision for the exact dataset identity.
   The existing approval is confined to the recorded `webpki-roots`
   1.0.12 dataset in `operator-image-fetch`. Record the new decision,
   archive and upstream identity, anchor tuple and licence text hash in
   the `webpki-roots-ccadb-dataset` exception and update the
   `[policy.decisions]` key in [provenance/config.toml](../provenance/config.toml).
   Update `LIC-ROOT-STORE-CDLA` in [provenance/obligations.toml](../provenance/obligations.toml)
   and verify the archive's `LICENSE` byte for byte against the
   [source licence text](../LICENSES/CDLA-Permissive-2.0.txt).
4. Send the exact base and candidate commits, archive identity, anchor
   delta and verification results through the
   [Platform integration and independent review path](../AGENTS.md#continuing-the-work).
   The reviewer checks the upstream commit and compares added, removed
   and changed anchors against the CCADB record, including any change
   to name constraints. Resolve differences and re-review the exact
   candidate before integration.

Run these checks from the Platform root. Use a Cargo home already seeded
with the reviewed locked archives and registry index, and fresh
`TLS_STAGE` and `TLS_HOST_TARGET` paths outside the checkout.

```sh
python3 -B -I scripts/test_fetch_notices.py -v RootStoreDatasetException
CARGO_HOME="$TLS_CARGO_HOME" sh scripts/stage-smoltcp.sh
python3 -B -I scripts/stage-native-tls-fixture.py \
    --stage "$TLS_STAGE" --cargo-home "$TLS_CARGO_HOME"
CARGO_HOME="$TLS_CARGO_HOME" CARGO_TARGET_DIR="$TLS_HOST_TARGET" \
    cargo +1.95.0 test --manifest-path tls/Cargo.toml \
    --target x86_64-unknown-linux-gnu --locked --offline -j2 \
    --lib --features root-store roots::tests
```

The Python test checks the tree's pin records and the narrow exception
without loading the archive. The Cargo test checks the anchors compiled
from it. With the pinned local inputs, use
`python3 -I scripts/provenance.py update` to refresh the recorded
inventory and `python3 -I scripts/provenance.py check --base "$BASE"`
to check the candidate against its Platform base. See the
[provenance commands](PROVENANCE.md#commands) for gate inputs and verdicts.
The fetch application's notices are generated from its own build.

For a release carrying the update, use the
[receipt-bearing operator image build](#include-the-client-in-an-operator-image).
Keep the candidate commit, `https-fetch.elf`, its build receipt, the
actual target dep-info and the image's `MANIFEST` together. From the same
clean checkout, generate the [fetch-enabled notices](PROVENANCE.md#document-enabled-operator-notices).

```sh
python3 -I scripts/provenance.py notices operator-image-fetch \
    --fetch-image-manifest "$IMAGE_OUT/MANIFEST" \
    --fetch-build-receipt "$FETCH_RECEIPT" \
    --fetch-deps tls/target/x86_64-unknown-absd/release/deps \
    --out "$FETCH_NOTICE_DIR"
```

Review `FETCH-COMPOSITION.json` with the exact image manifest and
receipt. Verify that the release carries the matching crate licence in
the image notices, the licence text in the source release, and
attribution to the Common CA Database in the release acknowledgements
without implying endorsement. Hold the candidate if the identity or
release evidence differs and retain the previous release for the
[normal rollback procedure](OPERATOR-RUNBOOK.md#7-roll-back-to-the-previous-pair).

A stale store is a real limit of this design: a root removed or
distrusted upstream stays trusted on a machine until it runs an
executable built after the bump. Nothing fetches a newer store.

The data is the Common CA Database's. Its use here implies no
endorsement by the CCADB or by any contributor to it.

Validation is the rustls WebPKI verifier's: a path from the server's
certificate through the intermediates it presents to a store anchor,
every signature, CA and path-length constraints, server-authentication
usage, name constraints, and the host name against the certificate's
subject alternative names. Before any HTTP byte is sent the client checks
again that one such path is valid from now through the rest of the fetch
deadline, and once more before the file is published.

What it does not do: no revocation checking (CRL, OCSP), no Certificate
Transparency, and no CCADB distrust-after dates, so a root distrusted
after the store was generated stays trusted until the store is replaced.
Any authority in the store can vouch for any name. A machine that should
reach only known servers pins an issuer instead.

## What an image contains

The release image installs `/bin/https-fetch` and its manual page, and no
issuer or server list. Whether a fetch is then granted depends on the
machine's `net-access` policy: a newly created configuration starts on
the interactive default, an image that brings its own policy keeps that,
and an installation from before the policy component keeps refusing until
its operator migrates. The pinned-issuer files described under
[Provision a pinned issuer](#provision-a-pinned-issuer) are optional. A
session cannot put them in `/etc`, which is read-only to sessions, and
`config` does not manage them. They are placed when an image is built,
or on a halted image, with the builder's `--etc` option from a Platform
checkout.

An image built without `--https-fetch-receipt` has neither the executable
nor its manual page.

## Include the client in an operator image

Use a clean Platform checkout and the normal core build inputs from the
[operator runbook](OPERATOR-RUNBOOK.md). Keep the Cargo home, ring stage,
receipt and image output outside that checkout.
With the accepted Utils input selected, first build the Platform and ports,
then build the HTTPS client and pass its receipt to the image builder.
The client build compiles ring's C and assembly sources on the build
host with Clang 18. No compiler is installed in the image.

```sh
export ABSD_PROFILE=core
scripts/prepare-and-build.sh
scripts/build-ports.sh
python3 -I scripts/build-native-tls-fixture.py --fetch-app \
    --stage "$TLS_STAGE" --cargo-home "$TLS_CARGO_HOME" --receipt "$FETCH_RECEIPT"
ABSD_SKIP_BUILD=1 scripts/build-operator-image.sh \
    --authorized-keys "$OPERATOR_KEYS" --etc "$SITE_ETC" \
    --https-fetch-receipt "$FETCH_RECEIPT" "$IMAGE_OUT"
```

### From a source release

The client's build receipt names the Git commit it was built from, and
the image builder accepts the receipt only in a checkout at that commit
with no uncommitted change under the Platform directory. A source
release therefore needs Git history of its own: clone the release tag,
or commit an extracted archive at its top directory before building
anything in it.

```sh
git init && git add -A && git commit -m 'ABSD source release'
```

Without a commit the client build stops and says so. In a source
release the Platform is one directory of the repository; files beside
it, such as other components and staging directories, do not count as
changes.

`scripts/fetch-crates.sh` downloads the client's crates with the others.
It checks ring's archive against the checksum in `tls/PIN.json`, stages
it with the two ABSD patches in `$ABSD_TLS_STAGE` (by default
`PLATFORM.staged-tls`, beside the Platform directory) and fetches the
locked crates of the `tls` workspace into the same Cargo home. Give the
client build that stage and that Cargo home.

The application build writes `https-fetch.elf` in the checkout. The image
builder checks its receipt and installs the exact bytes as `/bin/https-fetch`
with the command manual. The image manifest records their digests.
The image runs with ordinary shell resolution, so each session can invoke
`net https-fetch` without uploading the client. Use
`command -v https-fetch` to find the installed path.
The release build selects this option. `--private-https-fetch-receipt`
is the same option under its earlier name.

The image option contributes the executable, with its root store, and
the manual. A site that wants the pinned restriction supplies those
files, and its own network policy, separately with `--etc`. The client
takes its time from the system clock, as described below.

The client is built with the `root-store` feature of the `tls` package,
which links `webpki-roots`. No other program built from that package
selects it.

## Use HTTPS in an ordinary interactive session

An authenticated operator session on a new QEMU installation can fetch
directly under the installed default policy. Inspect the policy and the TLS
trust in force before fetching:

```sh
config show net-access
net https-fetch --trust
date --status
net https-fetch https://www.lua.org/ftp/lua-5.4.9.tar.gz lua-5.4.9.tar.gz
sha256sum lua-5.4.9.tar.gz
```

The default names the eligible interactive session contexts and granted
ports. It carries the configured connection, lifetime and byte bounds.
It applies to the shell's `net` command path. Services, builders and other
unattended workers keep their own separately configured authority. The
QEMU resolver is part of the default for that network. On a network without
a configured resolver the operator supplies the resolver for that network.

## Narrow or remove the interactive grant

Replace the existing policy when you want an exact allowlist or no outbound
connections. A stored header-only `absd-net-access/1` policy refuses every
destination. Use that explicit policy for an offline profile. An authenticated
operator can replace either policy on an installed machine without rebuilding
the image.

For example, use the Lua project’s source mirror from an SSH session. The
resolver below is for QEMU user networking. Use the resolver supplied for
your actual network.

```sh
cd /home/operator
printf '%s\n' 'absd-net-access/1' 'resolver 10.0.2.3' \
    'allow www.lua.org 443 for remote' > downloads.conf
config check net-access downloads.conf
config show
```

Use the current selector revision from `config show` in place of `REV`.

```sh
config apply REV net-access downloads.conf
config show net-access
net https-fetch --trust
date --status
```

The allow rule authorizes a connection to one exact hostname and port from
an authenticated SSH session. It does not establish the server’s identity.
The trust report shows the built-in public roots or the provisioned
pinned issuer. For a private mirror, provision the issuer through the
existing image configuration described below. Use a correct hardware or
operator-set clock before fetching. An unauthenticated network time estimate
cannot supply the certificate check.

```sh
net https-fetch https://www.lua.org/ftp/lua-5.4.9.tar.gz lua-restricted.tar.gz
sha256sum lua-restricted.tar.gz
```

Compare the digest to an independently obtained source pin. For this
example the [ports catalog](../cports/programs.tsv) records
`2335b6c582a52654f94612bf10d2f4672805d05329aa6568b1d8cd9e5c6fb8e6`.
The digest identifies the file contents. It neither authorizes a connection
nor determines which certificate the client trusts.

A direct request to an unlisted hostname must fail without publishing an
output file. The direct command refuses redirects. For one empty HTTP 302
from a public release link, explicitly authorize both names, including
the exact destination host on port 443. Set `url` to the original release
URL and `sha` to the independently obtained SHA-256, then run

```sh
host=release-assets.githubusercontent.com
net https-fetch --redirect "$host" "$url" | net https-fetch --follow "$host" "$sha" asset
```

Each stage uses its own request channel, trust check, DNS lookup and
connection. Neither stage transfers a grant, credential header or cookie.
Keep the commands together. The pipe carries a temporary URL that can
contain a signed query. Both commands check its exact destination before
the second lookup. A missing newline, multiple URLs, another redirect or
a digest mismatch prevents publication. The first response requires one
absolute HTTPS Location and Content-Length 0. It admits 8 KiB of headers
with lines up to 6 KiB to accommodate the release site's security policy.
Each stage has ten seconds for its network operation. The second reads the
bounded pipe input before starting its own timer.

Add or remove exact `allow` lines in the candidate file and apply it with the
new current revision. Apply replaces the policy as a whole. To return
to offline operation, apply a file containing only `absd-net-access/1`,
then verify that a previously allowed fetch is refused. Neither changing
the allowlist nor returning to offline operation requires rebuilding ABSD.

## Provision a pinned issuer

This is the optional restriction. Without it the client uses the
built-in root store.

Configure `/etc/net-access.conf` using the existing application
network admission procedure. It supplies the name resolver, the
allowed name and port, any applicable address range and the network
grant budget. The shell starts the executable without a NIC or block
device handle. It asks the issuer to resolve the URL name. It opens
one connection bound to the first eligible returned IPv4 answer. The
issuer checks the original name, answer, port and current lease on
that connection. A refused answer or open terminates the attempt.

The client reads `/etc/https-fetch.conf` and the operator's copy of the
direct issuer at `/etc/https-issuer.der`. The config has one lowercase
SHA-256 issuer SPKI pin followed by one to eight exact DNS name and
port lines. The URL chooses one provisioned authority and a request
path. A DNS answer alone does not establish a certificate identity.

```text
issuer-spki=<64 lowercase hex digits of the issuer SPKI SHA-256>
server=sources.example:443
server=mirror.example:4443
```

## Certificate time

The client checks certificates against the system clock. It reads the
clock once when the command starts. No file or argument supplies the
time, so a compiled program the operator runs cannot choose it. A
shell script is different: see below.

| `date --status` source | Time used |
| --- | --- |
| `rtc-unverified` | the system clock |
| `operator-asserted` | the system clock, as set with `clock set` |
| `sntp-unauthenticated-estimate` | the hardware clock, not the estimate |
| `unknown` | none: the command refuses |

Two things can move this time: an authenticated operator using
[`clock set`](../man/clock.1), which sshd logs with the session
identity, and whoever controls the machine's hardware clock. Under QEMU
that is the host. ABSD never writes the hardware clock, and ordinary
programs hold no handle that can set the system clock.

A shell script the operator runs, by path or as `sh FILE`, is read by
the operator's own shell and acts with the session's authority, as if
the operator had typed its lines. A `clock set` in such a script sets
the clock. A compiled program started from the same script still
cannot.

A time provider also decides which clock is used. A successful reply
from the configured server, within the step limit, replaces an
operator's `clock set`; the source becomes the network estimate and the
client goes back to the hardware clock. The server's reply is not
authenticated, so anyone on the network path can cause that change or
hold it off. They cannot supply the time itself. With a time provider
enabled, `clock set` therefore does not lastingly govern certificate
time. A hardware clock that reads 2026 or later but is wrong is used as
it is, without a refusal.

The command refuses when the system clock is not set, and when it needs
the hardware clock and that reads before 2026. Set the time with
`clock set UNIX_SECONDS`. With a hardware clock before 2026, disable
the time provider as well, for the reason above.

The reading is treated as accurate to one second. During the
transaction the client advances it with the existing [bounded AppTime
and issuer verification](NATIVE-HTTPS-DOCUMENT.md), which refuses when
the monotonic and hardware clocks disagree. A `clock set` during a
transfer does not change that transfer. The server name is used for
TLS SNI, certificate validation and the HTTP Host header. Both trust
cases use TLS 1.3 and HTTP/1.1 ALPN, and neither takes time from the
server. With a pinned profile a server whose certificate was not issued
directly by the pinned issuer is refused, whatever the root store holds.
TLS randomness comes from the CPU's RDRAND instruction, checked and
failing closed. That is not a production cryptographic-entropy claim,
and under QEMU's software emulation the values are QEMU's.
The checked certificate interval includes the remaining transaction
budget.

## Output and failure

The file response profile is one HTTP/1.1 200 with one explicit
Content-Length and identity encoding. The client refuses redirects,
a short body, extra bytes and incomplete TLS closure. Each response
has at most 4 MiB of body, 4 KiB of headers and the existing bounded
TLS buffers. The client uses a ten-second monotonic deadline by default.
Use `net https-fetch --timeout 60 HTTPS_URL FILE` to request a different
deadline between 1 and 60 seconds. The application network grant independently
limits the lifetime, scope and bytes and can end the transfer sooner. The local
absolute budget includes issuer attach, DNS resolution, OPEN, TLS, body,
close and publication. Before sending the HTTP request, the client verifies
that the server certificate remains valid through the remaining fetch
deadline with a margin for clock uncertainty. A longer timeout can therefore
refuse a certificate that expires soon.

The authenticated body streams in batches of up to 8 KiB to an exclusive
sibling staging file. The client synchronizes it and publishes it with a
no-replace rename after successful framing, TLS close and fresh
certificate and time checks. The
client prints the byte count and SHA-256 after publication. Compare
that digest with the publisher's separate verification material.
Known failures close the owning channel and remove the staging file.
An interrupted process or indeterminate rename can leave a private
staging name for the operator to inspect. Check the final path before
any retry. Shell cancellation retires the process through the normal
command lifecycle and the issuer drops its sole scope.

The Linux check in `scripts/test-https-fetch-peer.py` exercises the
same client/TLS path with the actual application broker and a separate
OpenSSL peer over loopback, once with a pinned issuer and once with a
root store whose anchor issues the peer's certificate through an
intermediate. The guest check `scripts/net-https-default.py` fetches a
public file through the built-in store on a machine with nothing
provisioned; it needs real outbound networking. The fixture provides its synthetic DNS
answer and captures the peer request. Native SSH handling and actual
link or device retirement require a supported guest run.
