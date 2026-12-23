#!/usr/bin/env python3
"""Mutation check of the ABSD engine's host tests (absd-coord #156 N2 TCP,
N3 IPv6/ND).

Each mutant is one exact source edit that breaks a declared TCP property;
the netstack host suite must fail on it, and the failure must include the
named test that guards that property.

  netstack-tcp-mutants.py [--only NAME ...] [--target-dir DIR]
      Runs the unmutated baseline first (it must pass), then each mutant.
      A mutant is KILLED only when cargo exits 101, at least one
      `test ... FAILED` line appears, and the expected test is among them.
      A build error, a timeout or any other exit is INVALID; a passing
      suite is SURVIVED. Edits use only a temporary copy of the engine.
      Exit 0 only when every mutant is KILLED.
  netstack-tcp-mutants.py --self-test
      No build: every mutant's original text occurs exactly once in its
      file and its expected test exists, so the list cannot rot silently.

Wrap the run in the host's resource limits (nice, taskset, systemd-run
MemoryMax); CARGO_BUILD_JOBS is passed through.
"""

import argparse
import runpy
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
TCP = "netstack/src/tcp.rs"
ADAPTER = "netstack/src/adapter.rs"
SERVICES = "netstack/src/services.rs"
ENGINE6 = "netstack/src/engine/v6.rs"
WIRE = "netstack/src/wire.rs"
WIRE6 = "netstack/src/wire6.rs"
ADAPTER6 = "netstack/src/adapter/v6.rs"
SECRET = "netstack/src/secret.rs"
STREAM6 = "netstack/src/adapter/stream6.rs"
S6 = "tests::stream6_contract::both_engines_answer_the_ipv6_stream_contract_identically"
SV6 = "tests::server6_contract::both_engines_answer_ipv6_inbound_grants_identically"
CH6 = "tests::contract6::ipv6_channel_replies_and_feedback_guard_match_on_both_engines"
R6 = "tests::route6_contract::both_engines_answer_the_explicit_ipv6_route_identically"
T = "tests::tcp::"
E6 = "tests::engine6::"

# (name, file, original, mutated, expected failing test)
MUTANTS = [
    ("rst-any-seq", TCP,
     "            if seq == tcb.rcv_nxt {\n                bump(&mut self.counters.resets_in);",
     "            if true {\n                bump(&mut self.counters.resets_in);",
     T + "reset_must_match_exactly_else_challenge_ack"),
    ("accept-out-of-window", TCP,
     "        if !acceptable {\n            if rst {",
     "        if false {\n            if rst {",
     T + "out_of_window_data_is_acknowledged_not_delivered"),
    ("deliver-duplicates", TCP,
     "            let skip = if lt(seq, tcb.rcv_nxt) {",
     "            let skip = if false {",
     "tests::tcp_diff::engines_agree_on_required_outcomes"),
    ("no-rto-backoff", TCP,
     "tcb.rto = (tcb.rto * 2).min(MAX_RTO_MS);\n                tcb.rtt_sample = None;",
     "tcb.rto = tcb.rto.min(MAX_RTO_MS);\n                tcb.rtt_sample = None;",
     T + "retransmission_backs_off_then_times_out_with_reset"),
    ("ignore-peer-window", TCP,
     "let window = tcb.snd_wnd.min(tcb.cwnd) as usize;",
     "let window = tcb.cwnd as usize;",
     T + "zero_window_persists_without_giving_up"),
    ("shrink-window", TCP,
     "        self.rcv_adv.wrapping_sub(self.rcv_nxt)\n",
     "        self.rcv_adv.wrapping_sub(self.rcv_nxt).saturating_sub(self.rx.held() as u32)\n",
     T + "held_out_of_order_data_never_shrinks_the_window"),
    ("forget-fin-on-close", TCP,
     "            State::SynReceived | State::Established => {\n                tcb.fin_queued = true;",
     "            State::SynReceived | State::Established => {\n                tcb.fin_queued = false;",
     T + "half_close_then_peer_close"),
    ("accept-ack-of-unsent", TCP,
     "        if lt(tcb.snd_max, ack) {",
     "        if false {",
     T + "ack_for_unsent_data_is_refused"),
    ("karn-violation", TCP,
     "tcb.rto = (tcb.rto * 2).min(MAX_RTO_MS);\n                tcb.rtt_sample = None;",
     "tcb.rto = (tcb.rto * 2).min(MAX_RTO_MS);",
     T + "rtt_estimate_sets_rto"),
    ("nagle-off-by-default", TCP,
     "            nagle: true,",
     "            nagle: false,",
     T + "nagle_holds_small_writes_until_acknowledged"),
    ("syn-resets-connection", TCP,
     "            // RFC 5961 4.2: a SYN in a synchronized state is challenged.\n            self.challenge(slot, now_ms);",
     "            // RFC 5961 4.2: a SYN in a synchronized state is challenged.\n            tcb.fail(TcpError::Reset);",
     T + "syn_on_established_connection_is_challenged"),
    ("no-ack-for-out-of-order", TCP,
     "                    Some(0) => tcb.ack_now = true, // out of order: duplicate ACK",
     "                    Some(0) => {}",
     T + "out_of_order_duplicate_and_overlap_deliver_each_byte_once"),
    ("no-fast-retransmit", TCP,
     "            if tcb.dupacks == 3 && tcb.recover.is_none() {",
     "            if tcb.dupacks == 300 && tcb.recover.is_none() {",
     T + "fast_retransmit_on_three_duplicate_acks"),
    ("fin-beyond-data", TCP,
     "            if le(tcb.rcv_nxt, fin_seq) && tcb.fin_at.is_none_or(|at| lt(fin_seq, at)) {",
     "            if le(tcb.rcv_nxt, fin_seq) {",
     T + "nothing_beyond_the_fin_is_delivered"),
    ("no-time-wait", TCP,
     "                State::FinWait2 => {\n                    tcb.state = State::TimeWait;",
     "                State::FinWait2 => {\n                    tcb.state = State::Closed;",
     T + "half_close_then_peer_close"),
    ("icmp-any-seq", TCP,
     "        if !(le(lowest, seq) && lt(seq, tcb.snd_max)) {",
     "        if false {",
     T + "fragmentation_needed_lowers_mss_and_resends"),
    ("no-retransmit-give-up", TCP,
     "                if bound.is_some_and(|bound| now_ms.saturating_sub(stalled) >= bound) {",
     "                if false {",
     T + "retransmission_backs_off_then_times_out_with_reset"),
    ("send-rewinds-data", TCP,
     "                let payload: Vec<u8> = tcb.tx.range(offset..offset + length).copied().collect();",
     "                let payload: Vec<u8> = tcb.tx.range(0..length).copied().collect();",
     "tests::tcp_diff::engines_agree_on_required_outcomes"),
    # Review (Kimi) findings, one mutant each.
    ("current-fin-unbounded", TCP,
     "                tcb.fin_at = Some(fin_seq);\n                tcb.rx\n                    .clip(tcb.rcv_nxt, fin_seq.wrapping_sub(tcb.rcv_nxt) as usize);\n            }\n            tcb.ack_now = true;\n        }\n        let mut delivered = false;",
     "                tcb.fin_at = Some(fin_seq);\n            }\n            tcb.ack_now = true;\n        }\n        let mut delivered = false;",
     T + "current_fin_bounds_reassembly_of_held_data"),
    ("syn-sent-bound-by-snd-nxt", TCP,
     "let acceptable = has_ack && lt(tcb.iss, segment.ack) && le(segment.ack, tcb.snd_max);",
     "let acceptable = has_ack && lt(tcb.iss, segment.ack) && le(segment.ack, tcb.snd_nxt);",
     T + "syn_ack_after_an_rto_rewind_is_accepted"),
    ("syn-received-bound-by-snd-nxt", TCP,
     "            if lt(tcb.snd_una, ack) && le(ack, tcb.snd_max) {",
     "            if lt(tcb.snd_una, ack) && le(ack, tcb.snd_nxt) {",
     T + "final_ack_after_an_rto_rewind_is_accepted"),
    ("fin-ack-needs-fin-out", TCP,
     "        if acked as usize > data && tcb.fin_queued {",
     "        if acked as usize > data && tcb.fin_out {",
     T + "fin_acknowledged_after_an_rto_rewind_is_not_resent"),
    ("dupacks-wrap", TCP,
     "            tcb.dupacks = tcb.dupacks.saturating_add(1);",
     "            tcb.dupacks = tcb.dupacks.wrapping_add(1);",
     T + "duplicate_acks_saturate"),
    ("error-masked-by-fin", TCP,
     "            if let Some(error) = tcb.error {\n                return Err(error);\n            }\n            if tcb.fin_received {",
     "            if tcb.fin_received {",
     T + "reset_after_fin_is_reported_not_masked_as_eof"),
    ("stale-persist", TCP,
     "            tcb.snd_nxt = tcb.snd_una;\n            tcb.persist_at = None;\n            tcb.persist_backoff = 0;",
     "            tcb.snd_nxt = tcb.snd_una;",
     T + "leaving_zero_window_cancels_the_persist_timer"),
    # Found by the scheduler fuzz (tests/tcp_sched.rs).
    ("pure-ack-at-snd-nxt", TCP,
     "            peer_port: self.peer_port,\n            seq: self.snd_max,\n            ack: self.rcv_nxt,\n            flags: TCP_ACK,",
     "            peer_port: self.peer_port,\n            seq: self.snd_nxt,\n            ack: self.rcv_nxt,\n            flags: TCP_ACK,",
     T + "pure_ack_after_an_rto_rewind_carries_the_next_new_sequence"),
    ("retransmission-clears-ack", TCP,
     "                if fresh {\n                    Self::acked_out(tcb);\n                }",
     "                Self::acked_out(tcb);",
     T + "pure_ack_after_an_rto_rewind_carries_the_next_new_sequence"),
    ("time-wait-accepts-reset", TCP,
     "        if rst && tcb.state == State::TimeWait {",
     "        if rst && tcb.state == State::TimeWait && false {",
     T + "time_wait_ignores_reset"),
    # Review round 2 (Kimi): the SYN-ACK through the shared bookkeeping.
    ("syn-ack-hand-advance-stall", TCP, "                // Through the same bookkeeping as every other advance of\n                // SND.UNA (stall epoch, RTT sample, timers).\n                Self::acknowledge(tcb, segment.ack, now_ms);", "                tcb.snd_una = segment.ack;\n                tcb.snd_nxt = segment.ack;\n                tcb.syn_acked = true;\n                Self::ack_progress(tcb, now_ms);",
     T + "syn_ack_clears_the_syn_stall_epoch"),
    ("syn-ack-hand-advance-rtt", TCP, "                // Through the same bookkeeping as every other advance of\n                // SND.UNA (stall epoch, RTT sample, timers).\n                Self::acknowledge(tcb, segment.ack, now_ms);", "                tcb.snd_una = segment.ack;\n                tcb.snd_nxt = segment.ack;\n                tcb.syn_acked = true;\n                Self::ack_progress(tcb, now_ms);",
     T + "syn_rtt_sample_is_consumed_by_the_syn_ack"),
    ("acknowledge-keeps-stall", TCP,
     "        tcb.stalled_since = None;\n        Self::ack_progress(tcb, now_ms);\n        acked",
     "        Self::ack_progress(tcb, now_ms);\n        acked",
     T + "final_ack_clears_the_syn_ack_stall_epoch"),
    # Inbound stream grants and the wire probe's configuration.
    ("inbound-filter-off", TCP,
     "        if self.reservations.iter().any(|r| {",
     "        if false && self.reservations.iter().any(|r| {",
     "tests::stream_contract::both_engines_answer_inbound_grants_identically"),
    ("probe-listeners-short", SERVICES,
     "        tcp_listeners: PORTS.len(),",
     "        tcp_listeners: 4,",
     "tests::services::probe_listeners_fit_its_limits"),
    ("exhausted-reported-as-config", ADAPTER,
     "        TcpError::Exhausted => NetError::Exhausted,",
     "        TcpError::Exhausted => NetError::Config,",
     "tests::services::probe_listeners_fit_its_limits"),
    # Strict server channel authority on the ABSD engine (review R8).
    ("authority-ignores-link", ADAPTER,
     "                && link_up\n",
     "\n",
     "tests::stream_contract::strict_channel_authority_matches_across_boundaries"),
    ("authority-ignores-clock", ADAPTER,
     "                    && now >= e.last_ms\n                    && now < e.expires\n                    && (e.accepted",
     "                    && now < e.expires\n                    && (e.accepted",
     "tests::stream_contract::strict_channel_authority_matches_across_boundaries"),
    ("authority-ignores-lifetime", ADAPTER,
     "                    && now >= e.last_ms\n                    && now < e.expires\n                    && (e.accepted",
     "                    && now >= e.last_ms\n                    && (e.accepted",
     "tests::stream_contract::strict_channel_authority_matches_across_boundaries"),
    ("stream-write-before-connect", ADAPTER,
     "        if !e.connected || (e.inbound && !e.accepted) {\n            return Err(StreamError::Again);\n        }\n        let handle = e.handle.ok_or(StreamError::Closed)?;\n        let state",
     "        if !e.connected || (e.inbound && !e.accepted) {\n            return Err(StreamError::Closed);\n        }\n        let handle = e.handle.ok_or(StreamError::Closed)?;\n        let state",
     "tests::stream_contract::both_engines_answer_the_stream_contract_identically"),
    # IPv6, ND and the v6 datagram contract (N3).
    ("na-unsolicited-moves-entry", ENGINE6,
     "        if !nd.solicited {\n            return Err(Drop::NdUnsolicited);",
     "        if false {\n            return Err(Drop::NdUnsolicited);",
     E6 + "advertisements_never_create_or_poison_entries"),
    ("na-override-ignored", ENGINE6,
     "                Some(mac) if mac == cached || nd.override_flag => mac,",
     "                Some(mac) => mac,",
     E6 + "advertisements_never_create_or_poison_entries"),
    ("na-proxy-accepted", ENGINE6,
     "        if nd.target != ip.source || nd.link.is_some_and(|mac| mac != ethernet.source) {",
     "        if nd.link.is_some_and(|mac| mac != ethernet.source) {",
     E6 + "advertisements_never_create_or_poison_entries"),
    ("na-off-link-accepted", ENGINE6,
     "        if !v6.config.on_link(nd.target) {",
     "        if false {",
     E6 + "advertisements_never_create_or_poison_entries"),
    ("na-solicited-multicast", ENGINE6,
     "        if wire6::multicast(ip.destination) && nd.solicited {",
     "        if false {",
     E6 + "advertisements_never_create_or_poison_entries"),
    ("nd-any-hop-limit", WIRE6,
     "    if ip.hop_limit != ND_HOP_LIMIT || icmp.code != 0",
     "    if icmp.code != 0",
     E6 + "solicitations_failing_validation_are_refused"),
    ("ns-any-target", ENGINE6,
     "        if nd.target != ours {\n            return Err(Drop::NdNotForUs);",
     "        if false {\n            return Err(Drop::NdNotForUs);",
     E6 + "solicitations_failing_validation_are_refused"),
    ("ipv6-group-mac-unchecked", ENGINE6,
     "            group && ethernet.destination == wire6::multicast_mac(ip.destination)",
     "            group",
     E6 + "solicitations_failing_validation_are_refused"),
    ("dad-probe-ignored", ENGINE6,
     "            AddressState::Tentative if dad_probe => {",
     "            AddressState::Tentative if false => {",
     E6 + "dad_conflicts_make_the_address_duplicate"),
    ("dad-skipped", ENGINE6,
     "            state: AddressState::Tentative,\n            dad_until",
     "            state: AddressState::Preferred,\n            dad_until",
     E6 + "dad_probes_once_then_the_address_is_preferred"),
    ("extension-header-parsed", WIRE6,
     "    if extension(next) {\n        return Err(Drop::Ipv6Extension);",
     "    if false {\n        return Err(Drop::Ipv6Extension);",
     E6 + "extension_headers_are_refused_by_name_and_unanswered"),
    ("udp6-zero-checksum", WIRE,
     "    if stored == 0 && mandatory {",
     "    if false {",
     E6 + "udp_contract_limits"),
    ("ipv6-own-source", ENGINE6,
     "            || (own_source && ip.next != wire6::NEXT_ICMPV6)\n",
     "",
     E6 + "sources_and_destinations_are_checked"),
    ("echo6-to-multicast", ENGINE6,
     "        if !unicast {\n            return Err(Drop::Icmpv6Multicast);",
     "        if false {\n            return Err(Drop::Icmpv6Multicast);",
     E6 + "echo_is_answered_to_unicast_from_known_neighbors_only"),
    ("feedback6-any-quote", ENGINE6,
     ".any(|record| record.packet == quote && record.mac == ethernet.source && fresh(record))",
     ".any(|record| fresh(record))",
     E6 + "feedback_matches_exact_recent_quotes_once"),
    ("feedback6-not-spent", ENGINE6,
     "                if record.as_ref().is_some_and(|record| record.packet == quote) {\n                    *record = None;",
     "                if record.as_ref().is_some_and(|record| record.packet == quote) {\n                    let _ = 0;",
     E6 + "feedback_matches_exact_recent_quotes_once"),
    ("adapter6-scope-ignored", ADAPTER6,
     "        if grant.peer.scope != config.scope\n            || !self.engine",
     "        if !self.engine",
     "tests::contract6::ipv6_session_replies_identical_on_both_engines"),
    ("adapter6-rewind-ignored", ADAPTER6,
     "        let result = if rewind { Err(Error::Stale) } else { self.live() };",
     "        let result = self.live();",
     "tests::contract6::ipv6_session_replies_identical_on_both_engines"),
    ("tcp6-v4-local-mss", TCP,
     "    const LOCAL_MSS: u16 = 1440;",
     "    const LOCAL_MSS: u16 = 1460;",
     "tests::tcp6::active_open_waits_for_nd_and_announces_the_ipv6_mss"),
    ("tcp6-v4-default-mss", TCP,
     "    const DEFAULT_MSS: u16 = 1220;",
     "    const DEFAULT_MSS: u16 = 536;",
     "tests::tcp6::active_open_waits_for_nd_and_announces_the_ipv6_mss"),
    ("tcp6-v4-pmtu-floor", TCP,
     "    const MIN_PMTU_MSS: u16 = 1220;",
     "    const MIN_PMTU_MSS: u16 = 536;",
     "tests::tcp6::packet_too_big_lowers_the_mss_to_the_ipv6_floor"),
    ("tcp6-port-unreachable-soft", ENGINE6,
     "            wire6::ICMP_UNREACHABLE if report.code == 4 => tcp::Advice::Unreachable { code: 3 },",
     "            wire6::ICMP_UNREACHABLE if report.code == 4 => tcp::Advice::Unreachable { code: 1 },",
     "tests::tcp6::port_unreachable_refuses_an_opening_connection"),
    ("tcp6-multicast-accepted", ENGINE6,
     "        if !unicast {\n            return Err(Drop::TcpBroadcast);",
     "        if false {\n            return Err(Drop::TcpBroadcast);",
     "tests::tcp6::no_listener_resets_and_multicast_is_refused"),
    ("secret-half-key", SECRET,
     "            tcp4: [word(&bytes, 0), word(&bytes, 8)],",
     "            tcp4: [word(&bytes, 0), 0],",
     "tests::secret::every_key_bit_reaches_its_own_table"),
    ("secret-shared-key", SECRET,
     "            tcp6: [word(&bytes, 16), word(&bytes, 24)],",
     "            tcp6: [word(&bytes, 0), word(&bytes, 8)],",
     "tests::secret::every_key_bit_reaches_its_own_table"),
    ("secret-fail-open", SECRET,
     "        fill(&mut bytes).map_err(|_| ConfigError::Entropy)?;",
     "        let _ = fill(&mut bytes);",
     "tests::secret::secrets_fail_closed_without_entropy"),
    ("secret-platform-fallback", SECRET,
     "        #[cfg(not(target_os = \"absd\"))]\n        Err(ConfigError::Entropy)",
     "        #[cfg(not(target_os = \"absd\"))]\n        Ok(Self::from_test_seed(0))",
     "tests::secret::secrets_fail_closed_without_entropy"),
    ("stream6-scope-ignored", STREAM6,
     "            || grant.peer.scope != config.scope\n",
     "",
     S6),
    ("stream6-fence-forgotten", ADAPTER6,
     "    pub(super) fn fence6(&mut self) {\n        self.stream6_fence();",
     "    pub(super) fn fence6(&mut self) {",
     S6),
    ("stream6-connect-timeout-ignored", STREAM6,
     "                    .is_some_and(|start| now.saturating_sub(start) >= e.grant.connect_timeout_ms)\n                {\n                    e.error = Some(Error::Timeout);",
     "                    .is_some_and(|_| false)\n                {\n                    e.error = Some(Error::Timeout);",
     S6),
    ("stream6-lifetime-ignored", STREAM6,
     "            } else if now >= e.expires {",
     "            } else if false {",
     S6),
    ("stream6-clock-ignored", STREAM6,
     "            e.error = if now < e.last_ms {",
     "            e.error = if false {",
     S6),
    ("stream6-write-after-shutdown", STREAM6,
     "        if e.write_closed {\n            return Err(Error::WriteClosed);",
     "        if false {\n            return Err(Error::WriteClosed);",
     S6),
    ("stream6-link-reason-lost", STREAM6,
     "                self.fence6();\n                Err(error)",
     "                self.fence6();\n                Err(Error::Stale)",
     S6),
    ("ipv6-lost-ignored", ADAPTER,
     "        self.stats.last_error = code;\n        self.engine.ipv6_lost();",
     "        self.stats.last_error = code;",
     "tests::contract6::ipv6_session_replies_identical_on_both_engines"),
    ("tcp6-parameter-problem-soft", ENGINE6,
     "            wire6::ICMP_PARAMETER_PROBLEM => tcp::Advice::Unreachable { code: 2 },",
     "            wire6::ICMP_PARAMETER_PROBLEM => tcp::Advice::Unreachable { code: 1 },",
     "tests::tcp6::parameter_problem_for_tcp_refuses_an_opening_connection"),
    ("tcp6-parameter-problem-any", ENGINE6,
     "        let no_tcp = (report.kind, report.code, report.detail)\n            == (wire6::ICMP_PARAMETER_PROBLEM, 1, 6);",
     "        let no_tcp = report.kind == wire6::ICMP_PARAMETER_PROBLEM;",
     "tests::tcp6::parameter_problem_for_tcp_refuses_an_opening_connection"),
    ("services6-not-listening", SERVICES,
     "            listeners.push((port, Family::V6, listener));\n",
     "",
     "tests::services::probe_services_serve_every_port_over_ipv6"),
    ("services6-wrong-table", SERVICES,
     "        Family::V6 => stack.recv6(c, buffer),",
     "        Family::V6 => Service::recv(stack, c, buffer),",
     "tests::services::probe_services_serve_every_port_over_ipv6"),
    ("na-unsolicited-completes-incomplete", ENGINE6,
     "        if !nd.solicited {\n            return Err(Drop::NdUnsolicited);\n        }\n        let target = nd.target;",
     "        let target = nd.target;",
     E6 + "an_unsolicited_advertisement_never_completes_a_pending_resolution"),
    ("na-dad-before-validation", ENGINE6,
     "        if nd.target != ip.source || nd.link.is_some_and(|mac| mac != ethernet.source) {\n            return Err(Drop::NdInvalid);",
     "        if nd.target != v6.config.address && (nd.target != ip.source || nd.link.is_some_and(|mac| mac != ethernet.source)) {\n            return Err(Drop::NdInvalid);",
     E6 + "only_a_valid_advertisement_fails_dad"),
    # IPv6 inbound grants (ipv6::stream::server) on NativeStack.
    ("inbound6-filter-off", TCP,
     "        if self.reservations.iter().any(|r| {",
     "        if false && self.reservations.iter().any(|r| {",
     SV6),
    ("server6-fault-ignores-link", STREAM6,
     "            } else {\n                link\n            };",
     "            } else {\n                None\n            };",
     SV6),
    ("server6-fault-ignores-clock", STREAM6,
     "            let fault = if now < e.last_ms {",
     "            let fault = if false {",
     SV6),
    ("server6-no-accept-deadline", STREAM6,
     "        e.boundary = now.saturating_add(e.grant.connect_timeout_ms).min(e.expires);",
     "        e.boundary = e.expires;",
     SV6),
    ("server6-no-lifetime-after-accept", STREAM6,
     "        e.accepted = true;\n        e.boundary = e.expires;",
     "        e.accepted = true;\n        e.boundary = u64::MAX;",
     SV6),
    ("server6-fence-keeps-listener", STREAM6,
     "            e.live = false;\n            if e.inbound {",
     "            e.live = false;\n            if false {",
     SV6),
    ("server6-io-before-accept", STREAM6,
     "        if entry.inbound && !entry.accepted {",
     "        if false {",
     SV6),
    # The IPv6 framed channel's FEEDBACK guard on NativeStack.
    ("channel6-stamp-ignores-generation", ADAPTER6,
     "            && self.live6().is_ok()\n            && self.v6.generation() == Some(stamp.generation())",
     "            && self.live6().is_ok()",
     CH6),
    ("channel6-loss-keeps-generation", ADAPTER,
     "        self.engine.ipv6_lost();\n        self.v6.lost();",
     "        self.engine.ipv6_lost();",
     CH6),
    # Kimi's REJECT of 890b5ac2: a reservation is released only by its owner.
    ("reservation-released-by-port", TCP,
     "            .retain(|r| (r.port, r.generation) != (handle.port, handle.generation));",
     "            .retain(|r| r.port != handle.port);",
     T + "a_reservation_is_released_only_by_its_own_handle"),
    # The explicit IPv6 route (the reference's ipv6/routing) on NativeStack.
    ("route6-resolves-the-peer", ENGINE6,
     "            self.route.filter(|route| own && route.peer == destination).map(|route| route.router)",
     "            self.route.filter(|route| own && route.peer == destination).map(|route| route.peer)",
     E6 + "the_routed_peer_is_reached_through_the_router_only"),
    ("route6-replies-take-the-route", ENGINE6,
     "            self.route.filter(|route| own && route.peer == destination).map(|route| route.router)",
     "            self.route.filter(|route| route.peer == destination).map(|route| route.router)",
     E6 + "the_routed_peer_is_reached_through_the_router_only"),
    ("route6-router-off-prefix", ENGINE6,
     "            && config.on_prefix(self.router)\n",
     "\n",
     E6 + "a_route_follows_the_reference_rule_and_is_installed_once"),
    ("route6-peer-on-prefix", ENGINE6,
     "            && !config.on_prefix(self.peer)\n",
     "\n",
     E6 + "a_route_follows_the_reference_rule_and_is_installed_once"),
    ("route6-replaced", ENGINE6,
     "        if v6.route.is_some() {\n            return Err(Ipv6Error::InUse);",
     "        if false {\n            return Err(Ipv6Error::InUse);",
     E6 + "a_route_follows_the_reference_rule_and_is_installed_once"),
    ("route6-any-off-prefix-peer", ENGINE6,
     "        self.config.on_prefix(peer) || self.route.is_some_and(|route| route.peer == peer)",
     "        self.config.on_prefix(peer) || self.route.is_some()",
     E6 + "a_route_follows_the_reference_rule_and_is_installed_once"),
    ("route6-grant-ignores-port", ADAPTER6,
     "        self.route.is_some_and(|route| route.peer == peer)",
     "        self.route.is_some_and(|route| route.peer.ip == peer.ip)",
     R6),
    ("route6-under-live-grant", ADAPTER6,
     "        if self.v6.route.is_some() || self.v6.active() || self.ipv6_stream_count() != 0 {",
     "        if self.v6.route.is_some() {",
     R6),
    ("route6-scope-ignored", ADAPTER6,
     "        if route.peer.scope != config.scope || route.peer.port == 0 || !engine_route.valid(&config) {",
     "        if route.peer.port == 0 || !engine_route.valid(&config) {",
     R6),
    ("route6-stream-refused", STREAM6,
     "            || (!config.on_prefix(grant.peer.ip) && !self.v6.routed(grant.peer))",
     "            || !config.on_prefix(grant.peer.ip)",
     R6),
    ("route6-inbound-admitted", STREAM6,
     "        if !config.on_prefix(grant.peer.ip) {\n            return Err(Error::Denied);",
     "        if false {\n            return Err(Error::Denied);",
     R6),
    ("busy-ignores-ipv6", ADAPTER,
     "        self.active() || self.engine.ipv6_config().is_some()",
     "        self.active()",
     "tests::contract6::ipv6_configuration_holds_ipv4_reconfiguration_on_both_engines"),
]


def test_names():
    names = set()
    for path in (ROOT / "netstack/src/tests").glob("*.rs"):
        module = path.stem
        for match in re.finditer(r"#\[test\]\s*fn\s+(\w+)", path.read_text()):
            names.add(f"tests::{module}::{match.group(1)}")
    return names


def self_test():
    names = test_names()
    problems = []
    for name, file, old, new, expected in MUTANTS:
        text = (ROOT / file).read_text()
        if text.count(old) != 1:
            problems.append(f"{name}: original text occurs {text.count(old)} times in {file}")
        if old == new:
            problems.append(f"{name}: no edit")
        if expected not in names:
            problems.append(f"{name}: expected test {expected} does not exist")
    if len({m[0] for m in MUTANTS}) != len(MUTANTS):
        problems.append("duplicate mutant names")
    if problems:
        sys.exit("NETSTACK TCP MUTANTS SELF-TEST FAILED\n" + "\n".join(problems))
    print(f"NETSTACK TCP MUTANTS SELF-TEST PASS mutants={len(MUTANTS)}")


def run_suite(suite, timeout):
    work, command, env = suite
    try:
        result = subprocess.run(command, cwd=work, capture_output=True, text=True,
                                timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return 124, "", []
    out = result.stdout + result.stderr
    failed = re.findall(r"^test (\S+) \.\.\. FAILED$", out, re.M)
    return result.returncode, out, failed


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--target-dir", default=str(ROOT / ".host-target"))
    ap.add_argument("--timeout", type=int, default=1800)
    args = ap.parse_args()
    self_test()
    if args.self_test:
        return
    if set(args.only or []) - {m[0] for m in MUTANTS}:
        sys.exit(f"NETSTACK TCP MUTANTS INVALID: unknown mutant names {sorted(set(args.only) - {m[0] for m in MUTANTS})}")
    reference = runpy.run_path(str(ROOT / "scripts/check-netstack-reference.py"))
    with reference["reference_suite"](Path(args.target_dir).resolve()) as suite:
        run_cases(args, suite)


def run_cases(args, suite):
    selected = [m for m in MUTANTS if not args.only or m[0] in args.only]
    rc, out, failed = run_suite(suite, args.timeout)
    if rc != 0 or failed:
        print(out[-3000:])
        sys.exit(f"NETSTACK TCP MUTANTS INVALID: the unmutated baseline does not pass (rc={rc})")
    for *_, expected in selected:
        if f"test {expected} ... ok" not in out.splitlines():
            sys.exit(f"NETSTACK TCP MUTANTS INVALID: baseline omitted {expected}")
    print("BASELINE PASS", flush=True)
    outcomes = {}
    for name, file, old, new, expected in selected:
        path = suite[0] / file
        original = path.read_text()
        try:
            path.write_text(original.replace(old, new, 1))
            rc, out, failed = run_suite(suite, args.timeout)
        finally:
            path.write_text(original)
        if rc == 101 and failed and expected in failed:
            outcome = "KILLED"
        elif rc == 0 and not failed:
            outcome = "SURVIVED"
        elif rc == 101 and failed:
            outcome = "SURVIVED-UNNAMED"
        else:
            outcome = "INVALID"
        outcomes[name] = outcome
        print(f"MUTANT {name}: {outcome} rc={rc} expected={expected} failed={','.join(failed[:4])}")
    bad = [n for n, o in outcomes.items() if o != "KILLED"]
    print(f"NETSTACK TCP MUTANTS {len(selected)} killed={len(selected) - len(bad)} not_killed={bad}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
