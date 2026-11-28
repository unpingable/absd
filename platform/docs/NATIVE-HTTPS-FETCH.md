# Fetch a file over provisioned HTTPS

`https-fetch` accepts an HTTPS URL and a fresh local output filename
in an ABSD shell. It uses the same application network grant that
the shell gives other commands through the `net` prefix.
It is a bounded client that a user runs for one file. It is not a
general URL client, a background service or an updater.

```sh
net https-fetch https://sources.example/project/source.tar.gz source.tar.gz
```

## What an image contains

The release image installs `/bin/https-fetch` and its manual page. It
installs no network grant, no issuer and no server list, so on that image
every fetch is refused before any packet is sent, until the files
described under [Provision a trust profile](#provision-a-trust-profile)
are in `/etc`. A session cannot put them there: `/etc` is read-only to
sessions, and `config` does not manage these files. They are placed when
an image is built, or on a halted image, with the builder's `--etc`
option from a Platform checkout.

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

The image option contributes the executable and manual only.
Supply the site's trust and network grant files separately with
`--etc`, and provision the time anchor after boot as described below.

## Provision a trust profile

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

From the guest, collect a boot-clock sample with
`https-fetch --sample`. An operator measuring the corresponding UTC
from an independently trusted time source adds the two fields below to
that exact three-line sample. Transfer it to `/home/operator/.https-time`
for the same boot.

```text
boot=<the printed boot identifier>
pit-ms=<the printed monotonic time in milliseconds>
rtc=<the printed hardware RTC observation in seconds>
utc-ms=<independently attested UTC for the sample in milliseconds>
uncertainty-ms=<upper bound on sample UTC error in milliseconds>
```

The application uses the existing [bounded AppTime and issuer
verification](NATIVE-HTTPS-DOCUMENT.md). It refuses a stale, imprecise,
contradictory, or different-boot anchor. The server name is used for
TLS SNI, certificate validation and the HTTP Host header. The profile
uses TLS 1.3, HTTP/1.1 ALPN and one pinned direct issuer. It does not
take time from the server or represent public Web PKI policy: there is
no root store, and a server whose certificate was not issued directly by
the pinned issuer is refused.
TLS randomness comes from the CPU's RDRAND instruction, checked and
failing closed. That is not a production cryptographic-entropy claim,
and under QEMU's software emulation the values are QEMU's.
The checked certificate interval includes the remaining transaction
budget.

## Output and failure

The initial response profile is one HTTP/1.1 200 with one explicit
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
OpenSSL peer over loopback. The fixture provides its synthetic DNS
answer and captures the peer request. Native SSH handling and actual
link or device retirement require a supported guest run.
