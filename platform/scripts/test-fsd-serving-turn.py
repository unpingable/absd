#!/usr/bin/env python3
"""Replay the production FSD data-channel serving turn with host pipe/kernel boundaries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--work', type=Path, required=True)
p.add_argument('--target-dir', type=Path, required=True)
p.add_argument('--mutants', action='store_true')
a = p.parse_args()
a.work.mkdir(parents=True, exist_ok=True)
source = (ROOT / 'ssh/src/fsd_server.rs').read_text()
# The turn starts where the pass's progress flag is set (#124 seeds it with expired routes).
start = source.index('        let mut progress = ')
end = source.index('        if let Some(since)=stopping {', start)
turn = source[start:end]
io = source[source.index('struct Io {'):source.index('/// Longest run of ticks')]
# The idle wait that ends a pass without progress: the rest of the loop body.
wait_start = source.index('        if !progress {', end)
wait = source[wait_start:source.index('\n    }\n}\n', wait_start) + 1]
assert wait.count('readiness::drain_wait(') == 1 and wait.rstrip().endswith('}')
template = (ROOT / 'tests/fixtures/fsd_serving_turn.rs.in').read_text()
# bff311c96 routes the turn's diagnostics through the shared line writer.
stderr_line = ROOT / 'src/stderr_line.rs'
binding = {
    'scope': __doc__ + '; actual Server/Registry/Inbox/Device, simulated physical pipes, ticks and authenticated kernel observations; excludes boot, shutdown and native scheduling',
    'source_sha256': {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in [ROOT / 'ssh/src/fsd_server.rs', ROOT / 'tests/fixtures/fsd_serving_turn.rs.in', ROOT / 'fsd/tests/common/mod.rs', stderr_line, Path(__file__)]},
    'turn_sha256': hashlib.sha256(turn.encode()).hexdigest(),
    'wait_sha256': hashlib.sha256(wait.encode()).hexdigest(),
}
(a.work / 'SOURCE.json').write_text(json.dumps(binding, indent=2) + '\n')
variants = [('production', turn)]
waits = {}
if a.mutants:
    anchor = '        for channel in readiness::round_robin(next, count) {'
    assert turn.count(anchor) == 1
    variants.append(('skips-management-for-full-reply', turn.replace(anchor, anchor + '\n            if io[channel].pending(){continue;}', 1)))
    # diag-231: the same-visit re-check after a reply-turn death transition.
    guard = '            if !server.active(channel){continue;}\n'
    check = guard + turn[turn.index(guard) + len(guard):turn.index('"a served lease row has endpoints");\n') + len('"a served lease row has endpoints");\n')]
    assert turn.count(guard) == 1 and turn.count(check) == 1 and check.count('debug_assert!') == 1
    variants.append(('serves-withdrawn-row-same-visit', turn.replace(guard, '', 1), 'reply_write_failure_withdraws_the_row_in_the_same_visit'))
    variants.append(('serves-withdrawn-row-unasserted', turn.replace(check, '', 1), 'reply_write_failure_withdraws_the_row_in_the_same_visit'))
    # fsd-effects: a withdrawn row's queue is refused before its ends close.
    hook = '&mut server,&mut |server,row,request|{'
    hook_end = '                });\n                if let Some(reference)=registry.take_violation(){'
    assert turn.count(hook) == 1 and turn.count(hook_end) == 1
    unrefused = turn[:turn.index(hook)] + '&mut server,&mut |_,_,_|{' + turn[turn.index(hook_end):]
    variants.append(('closes-withdrawn-row-unrefused', unrefused, 'a_withdrawn_rows_queued_request_is_read_and_refused_before_its_ends_close'))
    summary = '                    if more || inbox.len()>0 {server.refuse_unrecorded(row+1,1);}\n'
    assert turn.count(summary) == 1
    variants.append(('bound-loss-is-silent', turn.replace(summary, '', 1), 'a_queue_past_the_refusal_bound_is_summarized_not_silent'))
    # Slow-request timing (absd_fsd::slow): the record must name whether
    # the request committed, and must be printed at all.
    record = '                        slow_record(&line);'
    assert turn.count(record) == 1
    # (A dispatch-level commit=yes now arises only from CONFIG, a synchronous
    # exception; the step records' commit flag is pinned below.)
    variants.append(('slow-record-dropped', turn.replace(record, '                        let _ = line;', 1)))
    # Commit-step records derive commit=yes|no (a flush cycle is no).
    step_committed = '\n            let committed = server.fs.write_stats().commits != commits;'
    assert turn.count(step_committed) == 1
    variants.append(('slow-step-commit-always-yes', turn.replace(step_committed, '\n            let committed = { let _ = commits; true };', 1), 'the_idle_timer_begins_a_cycle_that_is_stepped_per_pass'))
    # Invariant 2 (docs/fsd-split-commit-20261120/CONTRACT.md): one step per pass, not a whole
    # cycle; parked channels are not served again.
    step = '        let work = server.commit_step(start).unwrap_or_else(|e| fatal(&format!("commit: {e:?}")));'
    assert turn.count(step) == 1
    variants.append(('whole-cycle-per-pass', turn.replace(step, step + '\n        if work != CommitWork::None { server.fs.finish_cycle().unwrap(); }', 1), 'a_commit_does_not_hold_an_independent_client'))
    parked = '            if server.parked(channel){'
    assert turn.count(parked) == 1
    variants.append(('dispatch-parked', turn.replace(parked, '            if false && server.parked(channel){', 1), 'a_parked_channel_is_not_served_again'))
    def mutant(name, old, new, test):
        assert turn.count(old) == 1, name
        variants.append((name, turn.replace(old, new, 1), test))
    # Routing (#124): expiry is progress even when every channel is otherwise idle.
    mutant('route-expiry-seed-false',
           'let mut progress = server.routed_pending() != 0\n'
           '            && server.expire_routes(absd_runtime::ticks()) > 0;',
           'let mut progress = false;', 'a_route_expiry_counts_as_progress_and_releases_the_asker')
    # A helper can exit after queuing a complete answer, or without one.
    helper_check = 'if helper && server.check_helper(channel, state(&io[channel])) {'
    mutant('helper-exit-not-observed', helper_check,
           'if false && helper && server.check_helper(channel, state(&io[channel])) {',
           'a_helper_exit_with_empty_pipes_answers_pending_and_later_requests')
    mutant('helper-exit-ignores-unread-bytes', helper_check,
           'if helper && server.check_helper(channel, state(&io[channel]).map(|mut pipes| { pipes.request_available = 0; pipes })) {',
           'a_queued_helper_answer_is_delivered_after_the_helper_exits')
    # lane fsd-release-20261120: CONTROL transport custody.
    mutant('admission-skipped', 'let admitted=match transport.as_mut() {Some(t) if channel==CONTROL=>t.admit(seq),_=>Ok(())};',
           'let admitted:Result<(),i64>=Ok(());', 'control_admission_refuses_a_wrong_pid_or_stale_seq_without_executing_it')
    mutant('record-skipped', 'if channel==CONTROL && admitted.is_ok() {record_control(&mut transport,&mut server.events,body.first().copied().unwrap_or(0),&reply);}', '',
           'control_rebind_reports_the_dispatch_record_and_swaps_only_the_transport')
    mutant('malformed-control-fatal', 'if channel==CONTROL && let Some(t)=transport.as_mut() {\n                        let fenced=',
           'if false && let Some(t)=transport.as_mut() {\n                        let fenced=', 'malformed_control_fences_without_stopping_fsd_and_rebind_recovers')
    mutant('fenced-control-dispatches', 'if channel==CONTROL && let Some(t)=transport.as_mut() && t.fenced().is_some() {', 'if false && let Some(t)=transport.as_mut() && t.fenced().is_some() {',
           'malformed_control_fences_without_stopping_fsd_and_rebind_recovers')
    mutant('old-inbox-unreported', 'not_executed:undispatched,', 'not_executed:Vec::new(),',
           'control_rebind_reports_the_dispatch_record_and_swaps_only_the_transport')
    mutant('retiring-pair-kept', 'None=>{this.inbox.discard();None},', 'None=>None,',
           'control_rebind_reports_the_dispatch_record_and_swaps_only_the_transport')
    mutant('recycle-never-quiet', '&& state(pair).is_some_and(|p|p.request_available==0&&p.reply_available==0&&p.request_writers==1&&p.reply_readers==1));',
           '&& false);', 'invalid_standby_retires_and_recycle_restores_it')
    mutant('reply-write-unfenced', 'if channel==CONTROL && let Some(t)=transport.as_mut() && t.fence(absd_fsd::control::Fence::ReplyWrite) {',
           'if false && let Some(t)=transport.as_mut() && t.fence(absd_fsd::control::Fence::ReplyWrite) {', 'control_reply_write_failure_fences_and_keeps_the_reply_for_rebind')
    mutant('standby-malformed-silent', 'refuse(reply_end,absd_fsd::control::REFUSED,0);', '',
           'malformed_first_standby_frame_is_refused_once_then_the_pair_retires')
    mutant('rebind-truncates', 'if valid.is_ok() && !absd_fsd::control::Control::rebind_fits(undispatched.len()) {', 'if false {',
           'rebind_beyond_the_listing_bound_is_refused_busy_without_effect_then_succeeds_exactly')
    mutant('fenced-drops-uncounted', 't.fenced_dropped(frames,this.inbox.len() as u64);this.inbox.discard();continue;', 'this.inbox.discard();continue;',
           'rebind_beyond_the_listing_bound_is_refused_busy_without_effect_then_succeeds_exactly')
    mutant('refusal-ignores-room', 'if pipe_info(reply).is_ok_and(|p|p[1] as usize>=refusal.len()){let _=absd_runtime::pipe_ready::write(reply,&refusal);}',
           'let _=absd_runtime::pipe_ready::write(reply,&refusal);let _=absd_runtime::pipe_ready::write(reply,&refusal);',
           'malformed_first_standby_frame_is_refused_once_then_the_pair_retires')
    mutant('record-only-on-success', 'if channel==CONTROL && admitted.is_ok() {record_control(',
           'if channel==CONTROL && admitted.is_ok() && reply.get(proto::HEADER..proto::HEADER+8)==Some(&0i64.to_le_bytes()[..]) {record_control(',
           'refused_and_failed_control_frames_are_recorded_exactly_like_successes')
    mutant('recycle-always-quiet', '&& state(pair).is_some_and(|p|p.request_available==0&&p.reply_available==0&&p.request_writers==1&&p.reply_readers==1));',
           '&& true);', 'recycle_is_refused_until_the_retiring_pair_is_quiet_and_exclusive')
    mutant('rebind-ignores-holders', 'let holders=state(&io[channel]).is_some_and(|p|p.request_writers==1&&p.reply_readers==1);', 'let holders=true;',
           'rebind_is_refused_while_another_process_holds_the_standby')
    mutant('recycle-on-any-channel', 'else if channel==CONTROL && transport.is_some() && body.first()==Some(&proto::op::RECYCLE) {',
           'else if transport.is_some() && body.first()==Some(&proto::op::RECYCLE) {', 'a_lease_channel_can_neither_rebind_recycle_nor_read_custody')
    mutant('custody-on-any-channel', 'else if channel==CONTROL && transport.is_some() && body.first()==Some(&proto::op::LEASE_CUSTODY) {',
           'else if transport.is_some() && body.first()==Some(&proto::op::LEASE_CUSTODY) {', 'a_lease_channel_can_neither_rebind_recycle_nor_read_custody')
    mutant('busy-before-validation', 'if valid.is_ok() && !absd_fsd::control::Control::rebind_fits(undispatched.len()) {',
           'if !absd_fsd::control::Control::rebind_fits(undispatched.len()) {', 'an_invalid_rebind_is_refused_and_retires_even_when_the_old_inbox_is_over_the_bound')
    # Seam with split commit (fsd-release contract section 8): a REBIND
    # waits for CONTROL's held reply, which is recorded when released.
    mutant('rebind-ignores-parked', '                    Some(_) if server.parked(CONTROL)=>None,\n', '',
           'a_release_waits_for_controls_held_reply_and_carries_it_after_its_commit')
    mutant('held-control-unrecorded', '            if released.channel==CONTROL {record_control(&mut transport,&mut server.events,released.op,&released.frame);}\n', '',
           'a_release_waits_for_controls_held_reply_and_carries_it_after_its_commit')
    mutant('released-reserve-unconfirmed', 'if released.channel==CONTROL {record_control(&mut transport,&mut server.events,released.op,&released.frame);}',
           'if released.channel==CONTROL {record_control(&mut transport,&mut server.events,0,&released.frame);}',
           'a_held_control_reserve_confirms_its_constructor_when_released')
    mutant('fence-stops-lease-service', 'if channel==CONTROL && let Some(t)=transport.as_mut() && t.fenced().is_some() {',
           'if let Some(t)=transport.as_mut() && t.fenced().is_some() {', 'lease_channels_are_served_while_control_is_fenced')
    # The logger's replies go out delimited: sent plain (as before), a
    # successor cannot find its reply behind a predecessor's partly read one.
    delimited = '                        io[channel].output = if io[channel].delimited.is_some() {absd_fsd::delimit::encode(&reply)} else {reply};'
    assert turn.count(delimited) == 1
    variants.append(('logger-replies-undelimited', turn.replace(delimited, 'io[channel].output = reply;', 1), 'a_logger_successor_starts_cleanly_after_its_predecessor_died_mid_reply'))
    # The request direction: what a dead logd generation left of a request
    # is dropped and reported, and its successor served.
    plain = '                            requests.push(&chunk[..count],&mut this.inbox);'
    report = 'channel_dropped(channel,&format!("reason=damaged-request runs={runs} bytes={bytes} last_claimed_pid={claimed} (unauthenticated)"));'
    assert turn.count(plain) == 1 and turn.count(report) == 1
    variants.append(('logger-requests-undelimited', turn.replace(plain, '                            this.inbox.push(&chunk[..count]);', 1), 'a_logger_generation_that_died_mid_request_costs_its_successor_nothing'))
    variants.append(('logger-damage-unreported', turn.replace(report, 'let _=(runs,bytes,claimed);', 1), 'a_logger_generation_that_claimed_its_successors_pid_then_damaged_the_channel_costs_it_nothing'))
    mutant('held-logger-reply-undelimited', 'io[released.channel].output = if io[released.channel].delimited.is_some() {absd_fsd::delimit::encode(&released.frame)} else {released.frame};',
           'io[released.channel].output = released.frame;', 'a_held_logger_reply_is_delimited_only_after_its_commit')
    retry_reply = 'if channel==CONTROL {record_control(&mut transport,&mut server.events,retry.body.first().copied().unwrap_or(0),&reply);}' + '\n                    io[channel].output = if io[channel].delimited.is_some() {absd_fsd::delimit::encode(&reply)} else {reply};'
    mutant('retried-logger-reply-undelimited', retry_reply, retry_reply.replace('if io[channel].delimited.is_some() {absd_fsd::delimit::encode(&reply)} else {reply}', 'reply'),
           'a_retried_logger_request_keeps_its_delimited_reply')
    # #263: a reply stopped at a full pipe takes the idle wait as a timed
    # write. The parent's branch (requests only) must fail the replay.
    caller = wait[wait.index('                if let Some(channel) = draining {'):wait.index('                } else if plan.handles().is_empty() {')]
    assert 'write_fsd_within' in caller
    waits['idle-wait-ignores-draining-reply'] = wait.replace(caller + '                } else if plan.handles().is_empty() {', '                let _ = draining;\n                if plan.handles().is_empty() {', 1)
    assert 'drain_wait' not in waits['idle-wait-ignores-draining-reply']
    variants.append(('idle-wait-ignores-draining-reply', turn, 'a_draining_reply_takes_the_idle_wait_byte_exact_through_a_stall_and_recovery'))
for name, body, *expect in variants:
    case = a.work / name
    (case / 'src').mkdir(parents=True, exist_ok=True)
    fixture = template.replace('@IO@', io).replace('@TURN@', body).replace('@WAIT@', waits.get(name, wait)).replace('@COMMON@', str(ROOT / 'fsd/tests/common/mod.rs'))
    fixture += f'\n#[path = {json.dumps(str(stderr_line))}] mod stderr_line;\n'
    (case / 'src/lib.rs').write_text(fixture)
    deps = ''.join(name + '={path=' + json.dumps(str(ROOT / path)) + '}\n' for name, path in [('absd-fs', 'fs'), ('absd-fsd', 'fsd')])
    (case / 'Cargo.toml').write_text('[package]\nname="fsd-serving-turn-proof"\nversion="0.1.0"\nedition="2024"\n[workspace]\n[dependencies]\n' + deps + '[profile.dev]\ndebug=0\n')
    env = dict(os.environ, CARGO_TARGET_DIR=str(a.target_dir / name), CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='2')
    run = subprocess.run(['cargo', '+1.95.0', 'test', '--manifest-path', str(case / 'Cargo.toml'), '--offline', '--target', 'x86_64-unknown-linux-gnu', '--', '--test-threads=1'], env=env, capture_output=True, text=True)
    (case / 'run.log').write_text(run.stdout + run.stderr)
    if name == 'production':
        if run.returncode:
            raise RuntimeError('actual production serving turn failed: ' + str(case / 'run.log'))
        print('PASS actual production serving turn: full reply, independent reserve, rotating lease management, slow-request timing, routed request expiry, helper lifecycle and the idle wait of a draining reply', flush=True)
    else:
        if run.returncode != 101 or 'panicked at' not in run.stdout + run.stderr:
            raise RuntimeError(name + ' was not assertion rejected')
        if expect and 'test ' + expect[0] + ' ... FAILED' not in run.stdout:
            raise RuntimeError(name + ' was not rejected by ' + expect[0])
        print('RED ' + name + ': actual serving-turn assertion rejects altered scheduling or timing', flush=True)
