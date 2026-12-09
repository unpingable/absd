# Declared differences: absd-netstack against absd_net::Stack

The SSH worker opens the startup NIC and selects its in-process engine in
`ssh/src/ssh_transport.rs`. Its listener and session loop use the shared
`absd_net::serve` byte-stream, readiness and host observation interfaces.
Application streams and SNTP retain their existing stream and datagram
interfaces on the same engine. The normal SSH build selects smoltcp and
the opt-in native build selects the ABSD engine. The worker still owns
the same NIC grant and publishes readiness in the existing order.

absd-coord #156 N4, row 4. This is the one table of every behaviour where
the ABSD-written engine (`absd_netstack::adapter::NativeStack`) answers
differently from the reference engine (`absd_net::Stack`, smoltcp 0.14)
behind the same contract. Everything not listed here is held identical by
a differential host test in `netstack/src/tests/` (the same request bytes
on both engines, compared byte for byte). An acceptor checks a switchover
against this table; a difference found that is not in it is a defect.

The default engine is still `Stack`. These differences become live in
sshd only when the owner selects `native-netstack` (N4-NOTE, "What the flip
would change").

## Behaviour served by both engines

| Area | NativeStack | Stack (reference) | Direction | Where declared / checked |
| --- | --- | --- | --- | --- |
| Engine secrets | Opens only with platform entropy (RDRAND); without it `ConfigError::Entropy`, so sshd's network does not start | Opens with a seed of boot id XOR clock (or MAC XOR clock) | refusal | `netstack/src/secret.rs`; `tests::secret` |
| TCP initial sequence numbers | RFC 6528: SipHash-2-4 keyed per family (two independent 128-bit keys) over the connection tuple, plus a 4 µs clock | smoltcp's single PCG32 stream from the seed, not keyed by the tuple | stricter | `netstack/src/tcp.rs`, `secret.rs`; the smoltcp side is the SECURITY lane's (lane/smoltcp-isn-20261121) |
| TCP `send` on a connection still opening (serve) | `Ok(0)`: nothing queued yet | `Err(Closed)` | toward truth | `netstack/src/adapter.rs` module doc |
| TCP receive burst per NIC backend (#263) | `open_net` and `reconfigure_ipv4` size the receive buffer to the backend's burst: at most 11,680 bytes (eight segments) on the e1000 and virtio-net, 1,460 (one) on the RTL8125, the I219 and an unknown backend. The window never exceeds free buffer, so that is what a connection can invite. `open_with` takes its `Limits` as given: the netstack probes ask for 65,535 bytes on any NIC and are not for a held backend | Keeps the configured buffer (up to 65,535 bytes) and clamps the advertised window to the same burst | less room | `netstack/src/adapter.rs` `net_rx_buffer`; `tests::tcp_loop::open_net_holds_each_peer_to_the_backends_receive_burst` |
| TCP retransmission timer | 1 s initial, 200 ms minimum (RFC 6298 2.4 says SHOULD 1 s), 60 s maximum RTO | smoltcp's own timers | own | `netstack/src/tcp.rs` (`INITIAL_RTO_MS`, `MIN_RTO_MS`, `MAX_RTO_MS`) |
| IPv4 datagram from a wrong source | Discarded at ingress; never occupies the grant's queue | Queued by the socket, then filtered on receive | refusal | `adapter.rs` module doc; `tests::contract` |
| IPv4 path MTU | No ceiling learned: `PathMtu` is never returned (`FragmentationNeeded` is still reported to the grant) | Learns and reports `PathMtu` | less | `adapter.rs` module doc |
| Stream grant buffers (IPv4 and IPv6, outbound and inbound) | The engine's TCP buffers (`Limits`), so a WRITE may queue more | 1024 bytes per direction | more room | `adapter/stream6.rs` doc; `tests::stream_contract`, `stream6_contract` compare replies, not room |
| Retired stream grant | Its slot is reusable at once; its local port stays in use until the engine finishes the close | The slot follows its smoltcp socket's release | earlier slot reuse | `adapter/stream6.rs` doc |
| Stream grant fence (outbound) | Established connections are reset | Discarded | louder | `adapter/stream6.rs` doc; inbound grants discard in software as the reference |
| IPv6 address after `configure_ipv6` | Duplicate Address Detection (RFC 4862) for `DAD_MS` (1 s): a datagram send answers `Again`, a SYN waits and is retransmitted | No DAD; usable at once | refusal while tentative | `adapter/v6.rs` doc; every IPv6 differential settles past DAD first |
| IPv6 address conflict | A valid NS from `::` or NA claiming our address while tentative makes it `Duplicate`; IPv6 stays off for the engine's life | No detection | refusal | `engine/v6.rs`; `tests::engine6` DAD tests |
| Neighbor Advertisements | Never create an entry; only a solicited NA resolves or changes one (an unsolicited S=0 NA never completes a pending resolution); no proxy NA (target must equal source); the R flag confers nothing | smoltcp's neighbor cache, behind the reference's ingress filter (an R-flag NA only from the routed gateway) | stricter | `engine/v6.rs` module doc; `advertisement_field_combinations_follow_the_policy` |
| ICMPv6 echo | Answered to a unicast request from a cached on-link neighbor, without a grant | Answered only through an `ipv6::echo_responder` grant | more | `engine/v6.rs` `icmp6_in` |
| Explicit IPv6 route table | One route slot: `configure_ipv6_route` never answers `Exhausted` (a second route is `InUse`) | `Exhausted` when smoltcp's route table is full | fewer outcomes | `adapter/v6.rs`; `tests::route6_contract` |
| Explicit IPv6 route, unsolicited traffic | Only an endpoint's or connection's own packets take the route: no echo reply, ICMPv6 error or reset to the routed peer | Routed ingress admits only granted UDP and TCP flows, so the same packets never reach smoltcp | same outcome, other mechanism | `engine/v6.rs` `next_hop`; `the_routed_peer_is_reached_through_the_router_only` |
| Plain IPv6 listeners (`listen6`, the wire probe only) | Accept any reachable peer, the routed peer included | No plain IPv6 listener API | probe only | `adapter/v6.rs`; sshd has no IPv6 listener |
| TCP out-of-order data held | The engine's own reassembly bound | smoltcp's assembler | own (RFC-allowed) | `tests::tcp_diff` module doc: during disorder each engine's delivered bytes are a prefix of the true stream, the prefixes may differ in length; after repair both deliver exactly the stream |
| Counters | NativeStack's named counters and drop reasons (`Counters`, `Drop`); they restart when `reconfigure_ipv4` builds a new engine | `absd_net::Stats` | different names | `netstack/src/lib.rs`; not yet surfaced to the operator (#158, N4 row 14) |

Held identical (selected; each by the named differential): datagram
admission and replies (`tests::contract`, `contract6`), ICMP and ICMPv6
feedback matching (`contract6`), stream grant replies over both families
(`stream_contract`, `stream6_contract`, `server6_contract`), the framed
channels (`contract6::ipv6_channel_*`), the explicit IPv6 route
(`route6_contract`), IPv4 reconfiguration refused while IPv6 is configured
(`contract6::ipv6_configuration_holds_ipv4_reconfiguration_on_both_engines`),
TCP delivery under disorder (`tcp_diff`).

## Every declared marker in the code, against this table

Every site in `netstack/src` (engine, adapters, differential tests) whose
comment declares a difference, a deviation or a declared refusal, from
`grep -rniE 'declared|difference|stricter|toward truth|the reference does'
netstack/src` at this commit, with the row that covers it. A marker with no
row here is a defect of this table.

| Code site | What it declares | Row, or why it is not a contract difference |
| --- | --- | --- |
| `adapter.rs:10` (module doc) | `send` while opening answers `Ok(0)`, reference `Closed` | TCP `send` on a connection still opening |
| `adapter.rs:21` (module doc) | wrong-source datagrams dropped at ingress; no path-MTU ceiling learned | IPv4 datagram from a wrong source; IPv4 path MTU |
| `adapter/stream6.rs:8` (module doc) | engine-sized buffers; retired slot reusable at once; fence resets; SYN waits during DAD | Stream grant buffers; Retired stream grant; Stream grant fence (outbound); IPv6 address after `configure_ipv6` |
| `adapter/v6.rs:3` (module doc) | DAD runs, a send answers `Again` while tentative | IPv6 address after `configure_ipv6` |
| `engine/v6.rs:8` (module doc) | extension headers refused by name; multicast only for ND; NA never creates, no proxy, unsolicited never changes | Neighbor Advertisements; extension headers: profile refusal, next row |
| `engine/v6.rs:431` | redirects refused | profile refusal (static configuration): `Drop::Icmpv6Unsupported`; the reference is static too and is not compared on router traffic |
| `engine/v6.rs:559` | only a solicited NA resolves or changes an entry | Neighbor Advertisements |
| `lib.rs:19` (crate doc) | no fragments, no forwarding, no multicast groups, source routes refused, UDP length must match | profile refusals: the reference's smoltcp is built without fragmentation (net/Cargo.toml features) and also forwards nothing; the fuzz (`tests::fuzz`, `fuzz6`) holds that the engine delivers nothing smoltcp rejects, not the reverse |
| `lib.rs:201`, `wire.rs:183` | IPv4 fragments refused (`Drop::Ipv4Fragment`) | profile refusal, as above (same outcome: smoltcp without reassembly drops them) |
| `lib.rs:265` | IPv6 extension headers, fragments included, refused | profile refusal (N3 invariant 1); the reference is not compared on extension headers (wire residual in N3-NOTE) |
| `lib.rs:281` | RS, RA, redirect and other ICMPv6 outside the profile refused | profile refusal, as `engine/v6.rs:431` |
| `wire.rs:429` | a segment with more than one of SYN, FIN, RST refused | profile refusal at ingress (`Drop::TcpMalformed`); not compared with smoltcp |
| `tcp.rs:29` | 200 ms RTO floor, below RFC 6298's 1 s SHOULD | TCP retransmission timer |
| `tests/tcp_diff.rs:12` | out-of-order prefixes may differ in length | TCP out-of-order data held |
| `tests/contract6.rs:136`, `stream6_contract.rs:349`, `server6_contract.rs:135` | the differential settles past the engine's DAD first | IPv6 address after `configure_ipv6` |
| `tests/server6_contract.rs:155` | a retired slot's reuse differs | Retired stream grant |

The secret, ISN, receive-burst, echo-without-grant, route-slot,
routed-unsolicited and counter rows are declared in their own modules' prose (`secret.rs`,
`tcp.rs`, `engine/v6.rs` `icmp6_in` and `next_hop`, `adapter/v6.rs`,
`lib.rs`) rather than by a marker word; they are listed above with those
sites.

## Surfaces only the reference serves

A release that claims one of these on the native engine needs it served
first (N4 row 3). None is reachable from the native sshd build, which links
absd-net without its `smoltcp` feature.

| Surface | Reference | NativeStack |
| --- | --- | --- |
| DHCPv4 client (`dhcpv4` feature, `absd_net::dhcp`) | served | not served: static IPv4 only |
| ICMP echo grants (`absd_net::echo`, `ping_once`, `echo_boundary_client`) | served | not served; the engine answers echo itself |
| IPv6 DAD, echo and echo-responder grants (`ipv6::dad`) | served | not served; the engine runs its own DAD and answers echo |
| IPv4 paired UDP/TCP DNS grant (`dns::tcp::Session`) | served | not served (the IPv6 pairing `ipv6::dns_tcp` runs on either) |
| Stream grants with the MTU refusal (`stream::Session::grant_mtu_refusal`) | served | not served |
| EtherType divert for raw frames (`Stack::divert`) | served | not served |
| Qualification probes in `src/bin` that construct `Stack` | reference workloads | not applicable |
