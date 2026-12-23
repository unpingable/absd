#!/usr/bin/env python3
"""Full actual runtime spawn entry; host image/channel/syscall boundaries are explicit stubs."""
import argparse,hashlib,json,subprocess,resource,re
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
ROOT=Path(__file__).resolve().parents[1]
def braced(text,marker):
 start=text.index(marker);at=text.index('{',start);depth,end=1,at+1
 while depth:depth+=(text[end]=='{')-(text[end]=='}');end+=1
 return text[start:end]

p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True);p.add_argument('--mutants',action='store_true');a=p.parse_args();a.work.mkdir(parents=True,exist_ok=True)
paths={'PROCESS':ROOT/'runtime/src/process.rs','PROCESS_PROFILE':ROOT/'runtime/src/process_profile.rs','CONSTRUCTION':ROOT/'runtime/src/construction.rs','STAGED_IMAGE':ROOT/'runtime/src/staged_image.rs','STARTUP_DELIVERY':ROOT/'runtime/src/startup_delivery.rs','CHILD_ENDPOINTS':ROOT/'runtime/src/child_endpoints.rs','SESSION':ROOT/'runtime/src/session.rs','FOREGROUND':ROOT/'runtime/src/foreground.rs','KEYBOARD_WIRE':ROOT/'runtime/src/keyboard_wire.rs','NETCHAN':ROOT/'runtime/src/netchan.rs','TERMINAL':ROOT/'runtime/src/terminal.rs','DISPLAY_LABEL':ROOT/'runtime/src/display_label_wire.rs','OUTCOME_PC':ROOT/'runtime/src/outcome_pc.rs','CRASH_RECORD':ROOT/'runtime/src/crash_record.rs'}
fixture=ROOT/'tests/fixtures/process_construction.rs.in';source=fixture.read_text()
for name,path in paths.items():source=source.replace('@'+name+'@',str(path))
# sshd's actual decision (launch.rs) and the one line that applies it to its child's spawn (absd.rs with_spawn_right).
sshd=ROOT/'served/src/absd.rs';launch=ROOT/'served-core/src/launch.rs';session_context=ROOT/'served-core/src/session_context.rs';policy=re.findall(r'^    absd_runtime::process::deny_spawn_to_children\(!spawn\);$',sshd.read_text(),re.M);assert len(policy)==1;source=source.replace('@SSHD_ROOT_SPAWN_POLICY@',policy[0]).replace('@SSHD_LAUNCH@',str(launch)).replace('@SSHD_SESSION_CONTEXT@',str(session_context))
session=a.work.resolve()/'session.rs'
session.write_text(paths['SESSION'].read_text()+'\npub enum Command { Shell, Exec(String), Sftp }\n')
source=source.replace(str(paths['SESSION']),str(session))
pkg=ROOT/'src/bin/pkg.rs'
pkg_policy=braced(pkg.read_text(),'fn set_package_spawn_policy(')
source=source.replace('@PACKAGE_SPAWN_POLICY@',pkg_policy)
(a.work/'fixture.rs').write_text(source)
(a.work/'SOURCE.json').write_text(json.dumps({'scope':__doc__,'sources':{str(f):hashlib.sha256(f.read_bytes()).hexdigest()for f in [*paths.values(),fixture,sshd,launch,session_context,pkg,ROOT/'broker/src/lib.rs',ROOT/'runtime/src/storage.rs',ROOT/'runtime/src/cwd.rs',ROOT/'tests/fixtures/image_path_resolution.rs.in',Path(__file__)]}},indent=2)+'\n')
subprocess.run(['rustc','--edition=2024','--crate-type=rlib','--crate-name','absd_broker',str(ROOT/'broker/src/lib.rs'),'-o',str(a.work/'libabsd_broker.rlib')],check=True)
subprocess.run(['rustc','--edition=2024','--test',str(a.work/'fixture.rs'),'--extern','absd_broker='+str(a.work/'libabsd_broker.rlib'),'-o',str(a.work/'fixture')],check=True)
subprocess.run([str(a.work/'fixture'),'--test-threads=1','--nocapture'],check=True)

# P2b: the image open itself, actual storage and cwd source (image_path_resolution.rs.in).
storage_rs=ROOT/'runtime/src/storage.rs';cwd_rs=ROOT/'runtime/src/cwd.rs';storage_text=storage_rs.read_text()
fs_open_start=storage_text.index('pub unsafe extern "C" fn __absd_std_fs_open(');fs_open_end=storage_text.index('    match path {',fs_open_start)
fs_open=storage_text[fs_open_start:fs_open_end]+'    -2\n}\n'
resolution=(ROOT/'tests/fixtures/image_path_resolution.rs.in').read_text().replace('@CWD@',str(cwd_rs)).replace('@IMAGE_FILE@',braced(storage_text,'impl ImageFile {'))
def resolve_test(name,fs_open_text,expect_pass):
 rust=a.work/(name+'.rs');rust.write_text(resolution.replace('@FS_OPEN@',fs_open_text));binary=a.work/name
 subprocess.run(['rustc','--edition=2024','--test',str(rust),'--extern','absd_broker='+str(a.work/'libabsd_broker.rlib'),'-o',str(binary)],check=True,capture_output=not expect_pass)
 run=subprocess.run([str(binary),'--test-threads=1'],capture_output=True,text=True);(a.work/(name+'.run.log')).write_text(run.stdout+run.stderr)
 if expect_pass:
  if run.returncode:raise RuntimeError(name+' failed:\n'+run.stdout+run.stderr)
  print('IMAGE PATH RESOLUTION OK: ./tool, sub/tool, ../bin/tool resolve against cwd on the FSD and mounted backends',flush=True)
 elif run.returncode!=101 or 'panicked at' not in run.stdout+run.stderr:raise RuntimeError(name+' not assertion-rejected')
 else:print('RED '+name+': relative image path reaches the open unresolved',flush=True)
resolve_test('image-path-resolution',fs_open,True)

if a.mutants:
 narrowed='absd_runtime::process::deny_spawn_to_children(true);'
 assert pkg_policy.count(narrowed)==1
 mutant=a.work/'pkg-retains-spawn.rs'
 mutant.write_text(source.replace(pkg_policy,pkg_policy.replace(narrowed,'')))
 mutant_bin=a.work/'pkg-retains-spawn'
 subprocess.run(['rustc','--edition=2024','--test',str(mutant),'--extern','absd_broker='+str(a.work/'libabsd_broker.rlib'),'-o',str(mutant_bin)],check=True)
 check='package_children_have_no_spawn_right_in_either_profile'
 run=subprocess.run([str(mutant_bin),'--exact',check],capture_output=True,text=True)
 (a.work/'pkg-retains-spawn.run.log').write_text(run.stdout+run.stderr)
 if run.returncode!=101 or f'test {check} ... FAILED' not in run.stdout:
  raise RuntimeError('pkg-retains-spawn was not rejected by the spawn-right assertion')
 print('RED pkg-retains-spawn: package launch must remove the child spawn right',flush=True)
 production=paths['PROCESS'].read_text()
 variants=[
  ('anonymous-accounted-pipe','Some(created)=>match unsafe{syscall3(59,created.token.ok_or(-116i64)?,class,0)} {','Some(_)=>match unsafe{syscall3(SYS_PIPE_CREATE,0,0,0)} {'),
  ('label-sent-to-old-kernel','if display_labels_supported() { display_label::record_for_path(path) } else { None }','display_label::record_for_path(path)'),
  ('builder-abandons-created','impl Drop for Created {fn drop(&mut self){self.abort();}}','impl Drop for Created {fn drop(&mut self){}}'),
  ('commit-keeps-abort-custody','if let Some(created)=self.constructed.as_mut(){created.token=None;}','let _ = &self.constructed;'),
  ('child-cwd-not-inherited','b"" => cwd::get().to_vec(),','b"" => b"/".to_vec(),'),
  ('startup-checked-after-construct','    preflight(request,&predicted,&args,&env,&child_cwd,path,&mut record)?;\n',''),
  ('preflight-shape-drops-terminal','terminal:terminal.is_some() || terminal_handle!=0,','terminal:false,'),
  ('preflight-shape-drops-legacy-channels','channels:planned_channels,','channels:0,'),
  # The cwd check back after construction (its pre-fix place), as pairs.
  ('cwd-checked-after-construct',[('    validate_child_cwd(accounted_plan.as_ref(), &child_cwd, request.cwd_length != 0 && !matches!(accounted_plan, Some(crate::fsd::Plan::Escrow(_))))?;\n',''),
   ('    let plan = match accounted_plan{Some(plan)=>plan,None=>crate::fsd::plan_child()?};\n','    let plan = match accounted_plan{Some(plan)=>plan,None=>crate::fsd::plan_child()?};\n    if let Err(code) = validate_child_cwd(Some(&plan), &child_cwd, request.cwd_length != 0 && !matches!(plan,crate::fsd::Plan::Escrow(_))) { crate::fsd::child_failed(&plan); return Err(code); }\n')]),
  ('reserves-before-load','let request = [offset, bytes.as_ptr() as u64, bytes.len() as u64];','if let Some(selection)=self.escrow{crate::fsd::publish_loaded(token,selection)?;}let request = [offset, bytes.as_ptr() as u64, bytes.len() as u64];'),

 ]
 for name,anchor,*replacement in variants:
  pairs=anchor if isinstance(anchor,list) else [(anchor,replacement[0])]
  text=production
  for old,new in pairs:
   assert text.count(old)==1,name
   text=text.replace(old,new,1)
  changed=a.work/(name+'-process.rs');changed.write_text(text)
  rust=a.work/(name+'.rs');rust.write_text(source.replace(str(paths['PROCESS']),str(changed)))
  binary=a.work/name
  compiled=subprocess.run(['rustc','--edition=2024','--test',str(rust),'--extern','absd_broker='+str(a.work/'libabsd_broker.rlib'),'-o',str(binary)],capture_output=True,text=True)
  (a.work/(name+'.compile.log')).write_text(compiled.stdout+compiled.stderr)
  if compiled.returncode:raise RuntimeError(name+' did not compile')
  run=subprocess.run([str(binary),'--test-threads=1','--nocapture'],capture_output=True,text=True)
  (a.work/(name+'.run.log')).write_text(run.stdout+run.stderr)
  if run.returncode!=101 or 'panicked at' not in run.stdout+run.stderr:raise RuntimeError(name+' not assertion-rejected')
  print('RED '+name+': actual runtime entry rejects incorrect ownership/ordering',flush=True)
 for name,anchor,replacement in [('fsd-open-unresolved','crate::fsd::open(&resolve(path), raw_flags)','crate::fsd::open(path, raw_flags)'),
                                 ('fs-open-unresolved','fs.open(&normalize(path), flags)','fs.open(path, flags)')]:
  assert fs_open.count(anchor)==1,name
  resolve_test(name,fs_open.replace(anchor,replacement,1),False)
