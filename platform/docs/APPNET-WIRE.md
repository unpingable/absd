# Application-network audit and wire observations

`scripts/run-appnet-wire.sh` runs the bounded QEMU wire checks in
`scripts/appnet-wire.py`. Application capacity remains six grants and the wire
policy's grant lifetime remains 30 seconds. A further principal must receive a
typed quota refusal at full capacity, in less than 30 seconds.

The issuer consumes at most one queued frame per channel in each pass, using
a bounded read budget. It takes an already complete request together rather
than leaving its body queued across other session work. A frame that remains
incomplete retains its one-second framing deadline; the grant lifetime is
unchanged.

The appnet client waits for HELLO and replies on its existing timed pipe read.
It uses the time remaining in the current call and reserves the kernel's
trailing wake tick where it fits. The final millisecond uses the existing
one-tick wait so a reply can still arrive before the cutoff. That wait can
return after the deadline. The client accepts a complete reply only before
the deadline. Requests still run one at a time. HTTPS fetch also limits each
reply wait to the time left before its absolute fetch deadline and checks
cancellation, clock order and expiry before reporting received bytes.

The sshd journal provides ordinary version 1 audit records for explaining why
an application request was admitted or refused:

```text
APPNET LEASE v=1 lease=7 pid=99 request_sha256=<64 lowercase hexadecimal digits or none>
APPNET POOL v=1 lease=7 channel=0 scope=2 observed_ms=352425 live=6 capacity=6 min_remaining_ms=1 status=17
```

`LEASE` associates the session lease and shell PID with the SHA-256 of the exact
incoming SSH EXEC bytes; `none` means no EXEC digest is available. `POOL` names
the lease, channel and per-channel scope, with one record for that scope's first
OPEN. It reports the broker's saved observation immediately before that OPEN's
decision, using the same issuer time, and the actual reply status. `live` counts
effective grants, `capacity` is the application pool limit, and
`min_remaining_ms` is the shortest remaining lifetime among those grants, or
`none` if the pool is empty. `observed_ms` belongs to the issuer's monotonic
clock; it is not a host timestamp. Status 0 means admission and status 17 means
quota refusal. These are bounded audit records, without a fixture feature flag,
new management command or new IPC.

The wire test synchronizes its trusted journal follower before sending one
unique command, `true APPNET_QUOTA_<unique>; net ...`. The inert argument to
`true` gives the EXEC request a unique hash without changing the fetch. After
the response it synchronizes and checks follower completeness again, selects
exactly one matching `LEASE`, then exactly one `POOL` for that lease. Concurrent
foreign leases and their pool records cannot supply its witness. Duplicate
matching leases or multiple matching channel/scope records are ambiguous; the
consumer never chooses the latest record.

The decision is:

| Evidence and response | Result |
| --- | --- |
| Exactly correlated `live=6 capacity=6 min_remaining_ms>0`, status 17, client rc 3 with `quota` text, elapsed less than 30 seconds | PASS |
| That full witness with admission, another refusal, wrong client result, missing quota text or elapsed at least 30 seconds | FAIL |
| Missing, malformed, ambiguous or lost witness, wrong request hash, non-full pool, zero or absent remaining lifetime | INDETERMINATE apparatus |

An indeterminate cell stops without retrying into a pass. It writes
`appnet-quota-result.json` in the work directory, prints
`APPNET WIRE INDETERMINATE` with the machine-readable JSON, retains forensics and
exits 2. The receipt has schema version 1, disposition and reason, plus available
request, lease, scope, pool and client observations. PASS and FAIL quota decisions
also write that receipt and print `APPNET QUOTA`; a failed complete wire run
retains its existing exit 1. The ordinary `APPNET WIRE OK` marker requires the
remaining management and administration checks too.

The half-capacity throughput observation runs in its own one-session cell. The
harness stops and reaps that cell's SSH process and waits at most 60 seconds for
its drips to drain before starting the fresh two-session load. Partial setup
failures reap every SSH process they created. Six physical drips with eight
seconds of lifetime headroom plus the existing 1.5-second margin are only a
bounded setup hint. Incomplete setup is indeterminate. A physical connection
count never supplies the decision-time capacity witness.

The retained pairKa047/P713 failure remains a failure. Its first hostile grants
aged during a 23.6-second throughput measurement and subsequent startup. The
trace records expiry before the further principal's grant was minted.

A residual is that #230 synchronous FSD publication may lengthen command startup.
This is not established as the cause: the actual mode census reported mode 0;
mode 1 publication was not observed. Investigate if startup latency appears in
the #49 replay manifest or any operator-matrix timing regression.

The offline regression command is:

```sh
python3 -m unittest discover -s scripts/tests -p test_appnet_capacity.py -v
```

It executes the actual orchestration and typed consumer with substituted
external process, clock and fixture effects. It covers the retained timing,
cleanup, exact correlation, schema bounds, expiry, ambiguous and missing
witnesses, follower loss and the actual main indeterminate handler. It does not
replace the ordinary wire rerun.

## Appnet pipe transfers

Appnet transactions can move up to 1,024 bytes per request or reply pipe
transfer, within the native timed transfer and pipe capacity. The frame length
prefix and as much of its request body as fit share the first write. A
small request fits in one write. A client that has sent its request can
read the reply length and available body bytes in one initial transfer. If
that transfer returns bytes past the declared reply, the client closes the
channel. Later reads request only the remaining declared bytes. The scope
HELLO reader still stops exactly at its frame boundary. The stream payload
limit and single in-flight request are unchanged. A full 1,024-byte READ
body and its headers still require two issuer reply transfers when the
client drains the pipe between them. Handle short transfers at the current
byte offset, including on either side of the length prefix.

The HTTP `fetch` client asks for up to 998 bytes per stream READ. A full
reply fits one 1,024-byte pipe transfer with the two-byte length and both
12-byte headers. Short or fragmented replies use the same framing.

`fetch URL FILE` writes the body in batches of at most 8 KiB. While reads
keep finding data, a batch is written when it fills. When a read finds
nothing and the oldest unwritten byte is 250 ms old, the batch is written
then, at most once per 250 ms. The age is checked only at such an empty
read, so when a byte shows in FILE also depends on read, scheduling and
write latency. If that write fails, `fetch` exits with status 6. A complete
response is flushed and synced. After a network error, the idle bound or a
malformed response, `fetch` attempts to write the batch as it exits, does
not sync, and does not report a failure of that write. A fetch stopped from
outside loses its open batch unless a pause has already flushed it; one
stopped while a full batch is being written can also lose the bytes of the
read in flight. Standard output is not batched
this way.
