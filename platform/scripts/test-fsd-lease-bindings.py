#!/usr/bin/env python3
"""Actual FSD Server/Device lease transitions with pinned host dependencies."""
import argparse,hashlib,json,os,re,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True);p.add_argument('--mutants',action='store_true');a=p.parse_args();a.work.mkdir(parents=True,exist_ok=True)
build=subprocess.run(['cargo','build','-p','absd-fsd','--lib','--target','x86_64-unknown-linux-gnu','--offline','--locked','--message-format=json','-j2'],cwd=ROOT,env=dict(os.environ,CARGO_PROFILE_DEV_PANIC='unwind'),capture_output=True,text=True)
(a.work/'library-build.log').write_text(build.stdout+build.stderr)
if build.returncode:raise SystemExit(build.returncode)
records=[json.loads(line)for line in build.stdout.splitlines()]
linked={}
for name in ['absd_fs','absd_release','sha2']:
 record=next(r for r in records if r.get('reason')=='compiler-artifact'and r.get('target',{}).get('name')==name)
 linked[name]=next(Path(f)for f in record['filenames']if f.endswith('.rlib'))
# Cargo may place rlibs in separate per-crate artifact directories. Use its
# complete reported dependency closure rather than assuming one shared deps dir.
deps=sorted({str(Path(f).parent)for r in records if r.get('reason')=='compiler-artifact'
             for f in r.get('filenames',[])if f.endswith('.rlib')})
inputs=list((ROOT/'fsd/src').rglob('*.rs'))
for source in list(inputs):
 for include in re.findall(r'include_(?:str|bytes)!\(\s*"([^"]+)"',source.read_text()):
  path=(source.parent/include).resolve();path.relative_to(ROOT);inputs.append(path)
inputs=list(dict.fromkeys(inputs))
(a.work/'SOURCE.json').write_text(json.dumps({'scope':__doc__+'; kernel observations are explicit host inputs, no native scheduling claim','revision':subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(),'sources':{str(f.relative_to(ROOT)):hashlib.sha256(f.read_bytes()).hexdigest()for f in inputs},'linked':{str(f):hashlib.sha256(f.read_bytes()).hexdigest()for f in linked.values()},'dependency_dirs':deps},indent=2)+'\n')
# Per-test bound: generous for one host-side test on a loaded machine, far below a stall.
STEP_SECONDS=60
def run_stepwise(command,step=None):
 """Run the fixture once; each test's result line must arrive within `step` seconds of the previous.
 Output is read in raw chunks from the pipe's fd and split into lines here, so a partial line with no
 newline can never block the deadline; the deadline is measured from the last complete result line."""
 import os,selectors,time
 step=STEP_SECONDS if step is None else step
 process=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 fd=process.stdout.fileno();os.set_blocking(fd,False)
 selector=selectors.DefaultSelector();selector.register(fd,selectors.EVENT_READ)
 data=b'';lines=[];last=time.monotonic();last_line='start'
 while True:
  left=step-(time.monotonic()-last)
  if left<=0 or not selector.select(timeout=left):
   process.kill();process.wait()
   raise RuntimeError('fixture stalled: no test finished within %ss after: %s'%(step,last_line))
  try:chunk=os.read(fd,65536)
  except BlockingIOError:continue
  if not chunk:break
  data+=chunk
  while b'\n' in data:
   line,data=data.split(b'\n',1);text=line.decode(errors='replace')
   lines.append(text+'\n')
   if text.startswith('test ') or text.startswith('running '):last=time.monotonic();last_line=text.strip()
 if data:lines.append(data.decode(errors='replace'))
 # End of output is not the child's exit: it may close stdout and keep running. The same deadline
 # bounds the wait; on expiry this exact child is killed.
 try:process.wait(timeout=max(0.0,step-(time.monotonic()-last)))
 except subprocess.TimeoutExpired:
  process.kill();process.wait()
  raise RuntimeError('fixture stalled: closed its output but did not exit within %ss after: %s'%(step,last_line))
 return subprocess.CompletedProcess(command,process.returncode,''.join(lines),'')
def self_test_stepwise():
 """The deadline holds against a partial line with no newline, and never fires while tests progress."""
 # Complete lines first, then (after a pause, in a separate write) a partial line: a line-buffered
 # reader would block on the partial line; this one must not. Then a child that stalls before any
 # result, and one that closes its output but keeps running.
 for child in ['echo "running 2 tests"; echo "test tests::a ... ok"; sleep 0.5; printf "test tests::b ... "; sleep 30',
               'echo "running 1 tests"; sleep 30',
               'echo "running 1 tests"; echo "test tests::a ... ok"; exec 1>&- 2>&-; sleep 30']:
  try:run_stepwise(['sh','-c',child],step=2)
  except RuntimeError as error:
   assert 'stalled' in str(error),error
   if 'tests::a' in child:assert 'test tests::a ... ok' in str(error),error
   if 'exec 1>&-' in child:assert 'did not exit' in str(error),error
  else:raise AssertionError('a stalled fixture was not caught: '+child)
 done=run_stepwise(['sh','-c','echo "running 3 tests"; for i in 1 2 3; do sleep 1; echo "test tests::t$i ... ok"; done'],step=2)
 assert done.returncode==0 and done.stdout.count(' ... ok')==3,done.stdout
 print('PASS stepwise fixture deadline: partial-line stall and closed-output stall caught and named, steady progress allowed',flush=True)
self_test_stepwise()
variants=[None]
if a.mutants:
 variants += [
  ('accepts-preparing-data','if observation.phase()!=2 || words[18]!=1 || words[19]!=0{return Err(status::DENIED);}','if false{return Err(status::DENIED);}'),
  ('ignores-reservation-issue','if *held==reference=>Ok(index),','if held.words()[0]==reference.words()[0]=>Ok(index),'),
  ('cleans-before-related-fence','if related{return Ok(false);}','if false && related{return Ok(false);}'),
  ('settles-after-sync-error','if failed || previous==LeaseEffects::Unknown || self.fs.poisoned(){','if false && (failed || previous==LeaseEffects::Unknown || self.fs.poisoned()){'),
  ('reopens-locally-fenced-source','if *target!=observation.target() || *withdrawn || *fenced || *effects!=LeaseEffects::Prepared','if *target!=observation.target() || *withdrawn || *effects!=LeaseEffects::Prepared'),
  ('repeats-reservation-effects','if !fresh{return Ok(Err(observation));}','if false && !fresh{return Ok(Err(observation));}','fsd/src/lease_service.rs'),
  ('loses-refused-close-custody','Err(error)=>{close_error=Some(error);},','Err(error)=>{self.rows[row].as_mut().unwrap().ends[index]=0;close_error=Some(error);},','fsd/src/lease_service.rs'),
  ('waits-for-process-reap','let ended=dead || matches!(words[22],0|3|4);','if !observation.process_settled(){return Ok(());}let ended=dead || matches!(words[22],0|3|4);','fsd/src/lease_service.rs'),
  ('accepts-bad-exact-frame','if !proto::verify(&self.input[..total]){return Err(-74);}','if false && !proto::verify(&self.input[..total]){return Err(-74);}','fsd/src/inbox.rs'),
  ('forgets-partial-request-offset','let deadline=wire.ticks().saturating_add(budget);self.drive(wire,deadline)','self.pending.as_mut().unwrap().written=0;let deadline=wire.ticks().saturating_add(budget);self.drive(wire,deadline)','fsd/src/exact_exchange.rs'),
  # 4af483bd8 handles successors separately. Drop a partial conversation
  # where drive would retain its exact offsets for reconciliation.
  ('forgets-timeout-conversation','                        pending.live = false;', '                        self.pending = None;',
   'fsd/src/exact_exchange.rs','lease_exact_client_partial_request_timeout_retains_exact_offset_and_refuses_new_work'),
  ('scans-private-reply-payload','match pending.inbox.take_exact()? {','pending.inbox.idle();match pending.inbox.take_exact()? {','fsd/src/exact_exchange.rs'),
  ('keeps-serving-without-status','let _=self.close_ends(server,row,refuse);\n            if installed{let (_,ticket)=server.fence_lease_deferred(reference);self.keep_ticket(row,ticket);}Err(error)','Err(error)','fsd/src/lease_service.rs'),
  ('shutdown-accepts-new-reservation','if self.closing{return Err(status::DENIED);}','if false && self.closing{return Err(status::DENIED);}','fsd/src/lease_service.rs'),
  ('shutdown-forgets-pending-custody','self.rows.iter().filter(|entry|entry.is_some()).count()','0','fsd/src/lease_service.rs'),
  ('shutdown-grace-claims-clean','if pending_leases!=0{','if false && pending_leases!=0{','fsd/src/readiness.rs'),
  # diag-231 (fsd status 3): every death transition withdraws the served row
  # at once; the named test must itself go RED, not only the structure check.
  ('child-eof-keeps-serving','usize){self.withdraw(server,row);}','usize){if let Some(Some(entry))=self.rows.get_mut(row){entry.dead=true;}let _=server;}','fsd/src/lease_service.rs','lease_service_child_eof_withdraws_the_row_before_management'),
  ('shutdown-keeps-serving','for row in 0..self.rows.len(){self.withdraw(server,row);}','for entry in self.rows.iter_mut().flatten(){entry.dead=true;}let _=server;','fsd/src/lease_service.rs','lease_service_shutdown_withdraws_every_served_row'),
  ('refused-close-keeps-serving','        self.withdraw(server,row);\n        let mut close_error=None;','        self.rows[row].as_mut().unwrap().dead=true;let _=&server;\n        let mut close_error=None;','fsd/src/lease_service.rs','lease_service_refused_close_after_exit_withdraws_the_row'),
  ('withdraw-is-registry-local','entry.dead=true;server.withdraw_lease(entry.reference);','entry.dead=true;let _=server;','fsd/src/lease_service.rs','lease_service_child_eof_withdraws_the_row_before_management'),
  ('withdraw-keeps-endpoints','entry.dead=true;server.withdraw_lease(entry.reference);','server.withdraw_lease(entry.reference);','fsd/src/lease_service.rs','lease_service_child_eof_withdraws_the_row_before_management'),
  ('withdraw-fences','{*active=false;*withdrawn=true;}','{*active=false;*withdrawn=true;if let Role::Lease{fenced,..}=&mut self.channels[index].role{*fenced=true;}}','fsd/src/server.rs','lease_withdrawal_leaves_fencing_and_related_scratch_to_fence_lease'),
  ('withdrawn-lease-reactivates','*target!=observation.target() || *withdrawn || *fenced','*target!=observation.target() || *fenced','fsd/src/server.rs','lease_withdrawal_is_terminal_at_the_server'),
  ('withdraw-keeps-serving-stale-handle','{*active=false;*withdrawn=true;}','{*withdrawn=true;}','fsd/src/server.rs','lease_service_withdrawn_row_excludes_its_stale_live_handle'),
  ('withdraw-not-terminal','{*active=false;*withdrawn=true;}','{*active=false;}','fsd/src/server.rs','lease_withdrawal_is_terminal_at_the_server'),
  # diag-231 H1a defence: a fenced pre-commit kernel row is recorded and ended, never fatal or silent.
  ('fenced-pre-commit-is-fatal','            Err(crate::lease_status::PRE_COMMIT_FENCED)=>{\n                self.withdraw(server,row);let _=self.kernel.cancel(reference);Err(status::AGAIN)\n            },\n','','fsd/src/lease_service.rs','lease_service_fenced_pre_commit_row_is_recorded_and_ended_never_fatal'),
  ('fenced-pre-commit-is-silent','{self.violation=Some(reference);return Err(crate::lease_status::PRE_COMMIT_FENCED);}','{return Err(crate::lease_status::PRE_COMMIT_FENCED);}','fsd/src/lease_service.rs','lease_service_fenced_pre_commit_row_is_recorded_and_ended_never_fatal'),
  ('fenced-pre-commit-not-ended','self.withdraw(server,row);let _=self.kernel.cancel(reference);Err(status::AGAIN)','Err(status::AGAIN)','fsd/src/lease_service.rs','lease_service_fenced_pre_commit_row_is_recorded_and_ended_never_fatal'),
  ('reserve-fenced-not-cancelled','                let _=self.kernel.cancel(reference);return Err(crate::lease_status::PRE_COMMIT_FENCED);','                return Err(crate::lease_status::PRE_COMMIT_FENCED);','fsd/src/lease_service.rs','lease_service_fenced_pre_commit_row_at_reserve_is_recorded_and_cancelled'),
  ('reserve-fenced-not-recorded','            Err(crate::lease_status::PRE_COMMIT_FENCED) if fresh=>{','            Err(crate::lease_status::PRE_COMMIT_FENCED) if fresh=>{self.violation=None;','fsd/src/lease_service.rs','lease_service_fenced_pre_commit_row_at_reserve_is_recorded_and_cancelled'),
  ('decoder-misses-fenced-pre-commit','w[16]<=1 && w[19]==1 &&','false &&','fsd/src/lease_status.rs','a_fenced_pre_commit_row_is_recognized_and_never_decoded'),
  # lane fsd-release-20261120 (I1/I2): in-place release order and custody.
  ('retire-before-fence-lease','        let (settled,ticket)=if installed{server.fence_lease_deferred(reference)}else{(Ok(true),None)};','        if observation.phase()!=4{self.kernel.retire(reference,true)?;}\n        let (settled,ticket)=if installed{server.fence_lease_deferred(reference)}else{(Ok(true),None)};','fsd/src/lease_service.rs','lease_retirement_never_follows_an_unknown_settlement'),
  # Split commit carries an unknown settlement twice: the fence's error, and
  # a ticket whose cycle never completes (a failed commit); retire despite both.
  ('retire-despite-unknown','        if !settled?{return Ok(());}\n        // Retirement tells the kernel the effects are settled: only once the\n        // cycle that makes them durable has completed. Until then the row is\n        // revisited pass after pass, keeping its ticket.\n        if self.rows[row].as_ref().unwrap().ticket.is_some_and(|ticket|server.fs.cycles_completed()<ticket){','        if !settled.unwrap_or(true){return Ok(());}\n        if false{','fsd/src/lease_service.rs','lease_retirement_never_follows_an_unknown_settlement'),
  ('release-skips-sync','        if wrote || self.fs.pending(){failed|=(self.settle_commit)(self).is_err();}','','fsd/src/server.rs','lease_accepted_write_sync_failure_does_not_settle_an_empty_open_table'),
  ('custody-forgets-ending-rows','entry.root.then_some(','(entry.root && !entry.dead).then_some(','fsd/src/lease_service.rs','lease_retirement_never_follows_an_unknown_settlement'),
  # lane fsd-release-20261120 (I3/I4/I5): CONTROL transport custody.
  ('admit-ignores-pid','if pid == 0 || self.pid.is_some_and(|known| known != pid) || seq <= self.executed_through {','if pid == 0 || seq <= self.executed_through {','fsd/src/control.rs','i4_admission_requires_the_latched_pid_and_a_fresh_sequence'),
  ('admit-ignores-freshness','if pid == 0 || self.pid.is_some_and(|known| known != pid) || seq <= self.executed_through {','if pid == 0 || self.pid.is_some_and(|known| known != pid) {','fsd/src/control.rs','i4_admission_requires_the_latched_pid_and_a_fresh_sequence'),
  ('rebind-any-generation','|| old_gen != self.primary_gen ||','||','fsd/src/control.rs','i4_rebind_names_the_current_generation_only_and_an_invalid_standby_retires'),
  ('rebind-skips-admission','        self.admissible(seq)?;\n        Ok((old_gen, standby_gen))','        Ok((old_gen, standby_gen))','fsd/src/control.rs','i4_rebind_names_the_current_generation_only_and_an_invalid_standby_retires'),
  ('invalid-standby-stays-usable','                self.standby_invalid();\n                return Err(code);','                return Err(code);','fsd/src/control.rs','i4_rebind_names_the_current_generation_only_and_an_invalid_standby_retires'),
  ('recycle-ignores-quiet','        if !quiescent {\n            return Err(status::BUSY);\n        }\n','','fsd/src/control.rs','i9_recycle_needs_quiet_and_the_exact_retiring_generation'),
  ('resolve-older-seq-not-executed','    if seq > report.executed_through {','    if seq != report.executed_through {','fsd/src/control.rs','i3_the_record_names_the_last_frame_that_entered_a_handler_whatever_its_status'),
  ('resolve-ignores-pid','    if report.executed_through != 0 && report.executed_through >> 32 != seq >> 32 {','    if false {','fsd/src/control.rs','i5_a_report_from_another_pid_or_a_mismatched_reply_is_a_contradiction'),
  ('resolve-trusts-reply-seq','Ok(crate::Taken::Frame { seq: found, body }) if found == seq && body.len() >= 8 && inbox.is_empty() =>','Ok(crate::Taken::Frame { seq: _found, body }) if body.len() >= 8 =>','fsd/src/control.rs','i5_a_report_from_another_pid_or_a_mismatched_reply_is_a_contradiction'),
  ('rebind-clears-contradiction','if resolution==Resolution::Contradiction{self.latched=true;self.blocked=true;}else{','if false{}else{','fsd/src/exact_exchange.rs','rebind_contradiction_latches_the_client_refused'),
  ('rebind-keeps-pending','self.pending=None;','','fsd/src/exact_exchange.rs','rebind_settles_a_timed_out_conversation_exactly_and_unblocks_the_client'),
  ('fits-off-by-one','        undispatched <= MAX_LIST','        undispatched <= MAX_LIST + 1','fsd/src/control.rs','listing_bound_is_exact_and_fence_counts_close_at_rebind'),
  ('fence-counts-survive-rebind','        (self.fenced_frames, self.fenced_bytes) = (0, 0);','','fsd/src/control.rs','listing_bound_is_exact_and_fence_counts_close_at_rebind'),
  ('forget-without-phase-4','        if retired.phase()!=4{return Ok(());}\n','','fsd/src/lease_service.rs','lease_is_never_forgotten_before_the_kernel_reports_it_retired'),
  ('retire-error-forgets','        if observation.phase()!=4{self.kernel.retire(reference,true)?;}','        if observation.phase()!=4{let _=self.kernel.retire(reference,true);}','fsd/src/lease_service.rs','lease_is_never_forgotten_before_the_kernel_reports_it_retired'),
  ('scratch-failure-settles','                match self.fs.remove_tree(&physical,true){Ok(_)|Err(Error::NotFound)=>{},Err(_)=>{','                match self.fs.remove_tree(&physical,true){Ok(_)|Err(_)=>{},#[allow(unreachable_patterns)]Err(_)=>{','fsd/src/server.rs','lease_scratch_removal_failure_is_unknown_and_never_retired'),
  ('reserve-failure-writes-dead-directly','if result.is_err(){self.withdraw(server,row);','if result.is_err(){self.rows[row].as_mut().unwrap().dead=true;','fsd/src/lease_service.rs','lease_service_dead_is_written_only_by_withdraw'),
 ]
for variant in variants:
 name=variant[0]if variant else'production';case=a.work/name
 for source in inputs:
  destination=case/source.relative_to(ROOT);destination.parent.mkdir(parents=True,exist_ok=True)
  data=source.read_bytes()
  if variant and source==ROOT/(variant[3] if len(variant)>3 else 'fsd/src/server.rs'):
   text=data.decode();assert text.count(variant[1])==1,name;data=text.replace(variant[1],variant[2],1).encode()
  destination.write_bytes(data)
 command=['rustc','--edition=2024','--test','--crate-name','absd_fsd',str(case/'fsd/src/lib.rs'),'-o',str(case/'fixture-bin')]
 for directory in deps:command+=['-L','dependency='+directory]
 for name_,library in linked.items():command+=['--extern',name_+'='+str(library)]
 compiled=subprocess.run(command,capture_output=True,text=True);(case/'compile.log').write_text(compiled.stdout+compiled.stderr)
 if compiled.returncode:raise RuntimeError(name+' did not compile')
 # One fixture run, bounded per test rather than as a whole: each test's result line must arrive
 # within STEP_SECONDS of the previous one, so a stall fails as the test that stalls, while a loaded
 # host's aggregate slowness cannot look like one.
 run=run_stepwise([str(case/'fixture-bin'),'--test-threads=1','lease_','control::tests::','rebind_']);(case/'run.log').write_text(run.stdout)
 if variant:
  if run.returncode!=101 or 'panicked at'not in run.stdout+run.stderr:raise RuntimeError(name+' was not assertion-rejected')
  if len(variant)>4 and not re.search(r'^test (\S+::)?tests::'+re.escape(variant[4])+r' \.\.\. FAILED$',run.stdout,re.M):raise RuntimeError(name+' was not rejected by '+variant[4])
  print('RED '+name+(' ('+variant[4]+')' if len(variant)>4 else '')+': actual Server refuses altered lease transition',flush=True)
 else:
  if run.returncode:raise RuntimeError('actual production lease schedules failed')
  print('PASS actual copied FSD Server/Device lease schedules',flush=True)
