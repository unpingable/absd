#!/usr/bin/env python3
"""Actual kill, bound-end, Created Attach/ABORT with real tables; VM/CPU effects are trace adapters."""
from pathlib import Path
import argparse,os,json,subprocess,hashlib
ROOT=Path(__file__).resolve().parents[1]
def item(source,marker):
 start=source.index(marker);end=source.index('{',start)+1;depth=1
 while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
 return source[start:end]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True);p.add_argument('--mutants',action='store_true');a=p.parse_args();a.work.mkdir(parents=True,exist_ok=False)
env=dict(os.environ,CARGO_PROFILE_DEV_PANIC='unwind')
build=subprocess.run(['cargo','build','--lib','--offline','--features','host-fixture','--message-format=json'],cwd=ROOT,env=env,text=True,capture_output=True)
(a.work/'library-build.log').write_text(build.stdout+build.stderr)
if build.returncode:raise SystemExit(build.returncode)
records=[json.loads(line)for line in build.stdout.splitlines()]
artifact=next(r for r in records if r.get('reason')=='compiler-artifact'and r.get('target',{}).get('name')=='absd_kernel')
library=next(Path(f)for f in artifact['filenames']if f.endswith('.rlib'));deps=next(Path(f).parent for f in artifact['filenames']if f.endswith('.rmeta'))
call=(ROOT/'src/syscalls.rs').read_text();begin=(ROOT/'src/sched_session.rs').read_text()
values={'@FSD_FINISH_VECTOR@':str(ROOT/'tests/fixtures/fsd-finish-v1.hex'),'@BEGIN_BOUND_END@':item(begin,'pub(crate) unsafe fn begin_bound_end('),'@FENCE_WRAPPER@':item(call,'pub(crate) unsafe fn fence_fsd_process('),'@SYSCALL_KILL@':item(call,'unsafe fn syscall_kill('),'@ISSUER_ADAPTER@':str(ROOT/'src/syscalls/fsd_escrow.rs')}
staged=(ROOT/'src/sched_staged.rs').read_text()
values['@FSD_TARGET@']=item(staged,'pub(crate) unsafe fn fsd_target(')
values['@ALLOCATION_ACCOUNT@']=item(staged,'pub(crate) unsafe fn allocation_account(')
values['@ATTACH_STAGE@']=item(staged,'pub(crate) unsafe fn attach(')
values['@WITH_LOADED_RESERVATION@']=item(staged,'pub(crate) unsafe fn with_loaded_reservation')
values['@RESERVED_TARGET@']=item(staged,'pub(crate) unsafe fn fsd_reserved_target(')
values['@COMMIT_RESERVATION@']=item(staged,'pub(crate) unsafe fn commit_reservation(')
# Substitute only the Native cache effect. Keep the slot lookup, declared
# image arms and their cfgs in the extracted completion function.
complete=item(staged,'pub(crate) unsafe fn complete(')
cache='Image::Native(image) => crate::arch_runtime::sync_executable(&space, image),'
host_cache='Image::Native(_) => unsafe { synchronize_image(&child) },'
assert complete.count(cache)==1
values['@COMPLETE_STAGE@']=complete.replace(cache,host_cache,1).replace('let space =','let _space =',1)

values['@INSTALL_RESERVED@']=item(staged,'pub(crate) unsafe fn install_reserved(')
values['@PUBLISH_UNPUBLISHED@']=item(staged,'pub(crate) enum SpawnAccounting {')+'\n'+item(staged,'pub(crate) struct Constructed {')+'\n'+item(staged,'impl SpawnAccounting {')+'\n'+item(staged,'impl Unpublished {')

sched=(ROOT/'src/sched.rs').read_text()
abort_type=next(line for line in sched.splitlines() if line.startswith('struct KernelAbort('))
values['@ABORT_EFFECTS@']=abort_type+'\n'+item(sched,'impl absd_kernel::spawn_transition::AbortEffects for KernelAbort {')
values['@ABORT_SPAWN@']=item(sched,'pub unsafe fn abort_spawn(')
values['@END_TRACE_EDGE@']=item(sched,'unsafe fn end_trace_edge(')
values['@DISCARD_UNPUBLISHED@']=item(sched,'pub(crate) unsafe fn discard_unpublished(')
values['@UNPUBLISHED_DROP@']=item(staged,'impl Drop for Unpublished')
values['@ABORT_ARM@']=item((ROOT/'src/syscalls/staged_spawn.rs').read_text(),'        SYS_SPAWN_ABORT =>')
values['@STAGED_SLOT@']=item(staged,'unsafe fn slot(')
values['@VALIDATE_STAGE@']=item(staged,'pub(crate) unsafe fn validate(')
values['@VALIDATE_KIND@']=item(staged,'unsafe fn validate_kind(')
values['@TAKE_STAGE@']=item(staged,'pub(crate) unsafe fn take(')
for marker,name in [('@PUBLISH_CHILD@','unsafe fn publish_child('),('@PUBLISH_CHILD_INNER@','unsafe fn publish_child_inner('),('@DISCARD_CHILD_HANDLE@','unsafe fn discard_unpublished_child(')]:values[marker]=item(call,name)
for marker, name in [('@PIPE_POLL@','unsafe fn pipe_poll('),('@PIPE_OPERATION@','unsafe fn pipe_operation('),('@TRY_PIPE_TRANSFER@','unsafe fn try_pipe_transfer('),('@SYSCALL_TRANSFER@','unsafe fn syscall_transfer(')]:values[marker]=item(call,name)
source=(ROOT/'tests/fsd-end-fence-host.rs.in').read_text()
for marker,value in values.items():source=source.replace(marker,value)
(a.work/'fixture.rs').write_text(source)
inputs={str(path):hashlib.sha256(path.read_bytes()).hexdigest()for path in [ROOT/'src/syscalls.rs',ROOT/'src/sched.rs',ROOT/'src/syscalls/staged_spawn.rs',ROOT/'src/sched_session.rs',ROOT/'src/syscalls/fsd_escrow.rs',ROOT/'src/sched_staged.rs',ROOT/'src/handle.rs',ROOT/'src/staged_attachment.rs',ROOT/'src/fsd_enrollment.rs',ROOT/'src/fsd_escrow.rs',ROOT/'src/object.rs',ROOT/'abi/src/syscall.rs',ROOT/'tests/fsd-end-fence-host.rs.in',ROOT/'tests/fixtures/fsd-finish-v1.hex',ROOT/'tests/fixtures/fsd-status-v1.hex',Path(__file__)]}
(a.work/'SOURCE.json').write_text(json.dumps({'kernel_revision':subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(),'host_library_sha256':hashlib.sha256(library.read_bytes()).hexdigest(),'sources':inputs,'scope':'Actual kill/bound-end/Created-abort/issuer paths; CPU, scheduler cleanup and interrupt effects are explicit host trace boundaries, not native evidence'},indent=2)+'\n')
compile=subprocess.run(['rustc','--edition=2024','--cfg','feature="smp-scheduler-test"',str(a.work/'fixture.rs'),'--extern','absd_kernel='+str(library),'-L','dependency='+str(deps),'-o',str(a.work/'fixture')],capture_output=True,text=True)
(a.work/'compile.log').write_text(compile.stdout+compile.stderr)
if compile.returncode:print(compile.stdout+compile.stderr);raise SystemExit(compile.returncode)
result=subprocess.run([str(a.work/'fixture')],capture_output=True,text=True);(a.work/'run.log').write_text(result.stdout+result.stderr);print(result.stdout+result.stderr,end='')
if result.returncode:raise SystemExit(result.returncode)
if a.mutants:
 for name,anchor,replacement in [('complete-skips-native-cache-sync',host_cache,'Image::Native(_) => {},'),
                                ('publication-skips-post-gap-accounting','''            if let Err(code) = unsafe { accounting.admit(current) } {
                unsafe { discard_unpublished_child(current, child, handle) };
                return code;
            }''',''),('constructed-admission-assumes-live-account','crate::syscalls::fsd_construction_live(construction.target)','Ok(())'),('nofs-publisher-forgets-construction','Some(_) => SpawnAccounting::UnaccountedConstruction(self.flags),','Some(_) => SpawnAccounting::Legacy,'),('nofs-skips-unaccounted-policy','SpawnAccounting::UnaccountedConstruction(child.flags).admit(current)','Ok::<(), i64>(())'),('nofs-publishes-after-account-fence','unsafe { crate::syscalls::fsd_construction_live(reservation.target()) }?;',''),('kill-without-fence','unsafe { fence_fsd_process(index) };',''),('intent-without-fence','        unsafe { crate::syscalls::fence_fsd_process(slot) };',''),('target-without-load-gate','if !stage.is_complete() {\n        return Err(ERROR_AGAIN);\n    }',''),('target-destructive-lookup','let stage = unsafe { slot(current) }\n        .get(token)\n        .map_err(|_| ERROR_INVALID)?;\n    if !stage.is_complete()', 'let stage = unsafe { slot(current) }.take(token).map_err(|_| ERROR_INVALID)?;\n    if !stage.is_complete()'),('poll-becomes-wait','Ok(None) if poll => WaitOutcome::Done(absd_kernel::syscall::ERROR_AGAIN),',''),('allocation-after-attach','if state.attached || state.redeemed {\n        return Err(ERROR_INVALID);\n    }',''),('created-abort-without-fence','unsafe { crate::syscalls::fence_fsd_process(index) };',''),('commit-retains-handle-on-refusal','table.entries[current]\n                .handles\n                .close(handle)\n                .expect("new process handle changed before publication");','            let _ = handle;'),('commit-skips-stack-prevalidation','unsafe { check_user_range(&space, USER_STACK_TOP - 24, 16, true) }\n            .map_err(|_| ERROR_FAULT)?;','')]:
  assert source.count(anchor)==1,name
  path=a.work/name;path.mkdir();(path/'fixture.rs').write_text(source.replace(anchor,replacement,1))
  compiled=subprocess.run(['rustc','--edition=2024','--cfg','feature="smp-scheduler-test"',str(path/'fixture.rs'),'--extern','absd_kernel='+str(library),'-L','dependency='+str(deps),'-o',str(path/'fixture')],capture_output=True,text=True)
  (path/'compile.log').write_text(compiled.stdout+compiled.stderr)
  if compiled.returncode:raise RuntimeError(name+' did not compile')
  run=subprocess.run([str(path/'fixture')],capture_output=True,text=True);(path/'run.log').write_text(run.stdout+run.stderr)
  if run.returncode!=101 or 'panicked at' not in run.stderr:raise RuntimeError(name+' was not rejected by assertions')
  if name=='complete-skips-native-cache-sync' and 'Native cache sync must run once' not in run.stderr:
   raise RuntimeError(name+' did not reach the cache-sync assertion')
  print('RED '+name+': assertion rejected incorrect transition')


if a.mutants:
 adapter_path=ROOT/'src/syscalls/fsd_escrow.rs';adapter=adapter_path.read_text()
 variants=[
  ('mutation-ignores-reservation-issue','if view.reference.issue != issue {\n        return Err(ERROR_STALE);\n    }','if false && view.reference.issue!=issue{return Err(ERROR_STALE);}'),
  ('retire-ignores-physical-closure','Ok(unsafe { super::pipes() }.lease_live(view.target.account, view.reference) == 0)','Ok(true)'),
  ('commit-drops-handed-off-pair','core::mem::forget(owned.take().expect("pair handoff twice"));','drop(owned.take().expect("pair handoff twice"));'),
  ('commit-replay-mints-handle','return unsafe { super::table() }.entries[current]\n            .handles\n            .process_handle(view.target.process)\n            .unwrap_or(0) as i64;','return unsafe{super::table()}.entries[current].handles.insert(Object::Process(view.target.process),super::RIGHT_WAIT|super::RIGHT_KILL).unwrap_or(0) as i64;'),
 ]
 for name,anchor,replacement in variants:
  assert adapter.count(anchor)==1,name
  path=a.work/name;path.mkdir();(path/'issuer.rs').write_text(adapter.replace(anchor,replacement,1))
  (path/'fixture.rs').write_text(source.replace(str(adapter_path),str(path/'issuer.rs')))
  compiled=subprocess.run(['rustc','--edition=2024','--cfg','feature="smp-scheduler-test"',str(path/'fixture.rs'),'--extern','absd_kernel='+str(library),'-L','dependency='+str(deps),'-o',str(path/'fixture')],capture_output=True,text=True)
  (path/'compile.log').write_text(compiled.stdout+compiled.stderr)
  if compiled.returncode:raise RuntimeError(name+' did not compile')
  run=subprocess.run([str(path/'fixture')],capture_output=True,text=True);(path/'run.log').write_text(run.stdout+run.stderr)
  if run.returncode!=101 or 'panicked at' not in run.stderr:raise RuntimeError(name+' was not rejected by assertions')
  print('RED '+name+': assertion rejected incorrect transition')
