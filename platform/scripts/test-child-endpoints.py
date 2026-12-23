#!/usr/bin/env python3
"""Actual deferred endpoint/cell ownership; kernel calls are explicit host boundaries."""
import argparse,hashlib,json,resource,subprocess
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True);p.add_argument('--mutants',action='store_true');a=p.parse_args();a.work.mkdir(parents=True,exist_ok=True)
paths={name:ROOT/'runtime/src'/file for name,file in [('CHILD_ENDPOINTS','child_endpoints.rs'),('SESSION','session.rs'),('FOREGROUND','foreground.rs'),('KEYBOARD_WIRE','keyboard_wire.rs'),('NETCHAN','netchan.rs'),('TERMINAL','terminal.rs'),('TERMINAL_WIRE','terminal_wire.rs')]}
paths['SH_FOREGROUND']=ROOT/'src/sh_foreground.rs'
fixture=ROOT/'tests/fixtures/child_endpoints.rs.in';text=fixture.read_text()
for name,path in paths.items():text=text.replace('@'+name+'@',str(path))
endpoint=paths['SH_FOREGROUND'].read_text().split('use super::sh_keyboard',1)[0]
(a.work/'sh_foreground_endpoint.rs').write_text(endpoint)
text=text.replace(str(paths['SH_FOREGROUND']),str(a.work/'sh_foreground_endpoint.rs'))
(a.work/'SOURCE.json').write_text(json.dumps({'scope':__doc__,'compiler':subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True),'sources':{str(f):hashlib.sha256(f.read_bytes()).hexdigest()for f in [*paths.values(),fixture,ROOT/'broker/src/lib.rs',Path(__file__)]}},indent=2)+'\n')
subprocess.run(['rustc','+1.95.0','--edition=2024','--crate-type=rlib','--crate-name','absd_broker',str(ROOT/'broker/src/lib.rs'),'-o',str(a.work/'libabsd_broker.rlib')],check=True)
variants=[None]
if a.mutants:variants += [
 ('allocates-during-arm','let issue = state.next.checked_add(1).ok_or(-11)?;','let _ = pipe(123,class)?;let issue = state.next.checked_add(1).ok_or(-11)?;','intent_and_capture_allocate_nothing'),
 ('stale-capture-allocates','if state.issue != issue || !state.captured || state.complete {','if false && (state.issue != issue || !state.captured || state.complete) {','cancelled_capture_cannot_allocate'),
 ('partial-finish-claims-ready','if state.issue != self.issue || !state.captured || !state.complete {','if state.issue != self.issue || !state.captured {','partial_materialization_refuses'),
 ('old-capture-closes-successor','close_pairs(&mut self.child);','let mut state=self.slot.state();let mut parent=core::mem::replace(&mut state.parent,[(0,0);N]);self.slot.store(state);close_pairs(&mut parent);close_pairs(&mut self.child);','cancelled_capture_cannot_allocate'),
 ('creates-cell-during-arm','let mut state=DEFERRED.0.get();if state.issue!=0 || NEXT.load(Ordering::Relaxed)!=0{return Err(-11);}','let _ = Publisher::new(size)?;let mut state=DEFERRED.0.get();if state.issue!=0 || NEXT.load(Ordering::Relaxed)!=0{return Err(-11);}','terminal_publisher_arm_defers_cell_creation','TERMINAL'),
 ('stale-terminal-capture-creates','if token==0 || state.issue!=issue || !state.captured || state.parent!=0 || self.handle!=0{return Err(-116);}','if token==0 || state.parent!=0 || self.handle!=0{return Err(-116);}','terminal_cancelled_capture','TERMINAL'),
 ('partial-cell-copy-leaks-writer','let publisher=Publisher::new(state.size)?;let child=duplicate(publisher.handle,RIGHT_READ)?;','let publisher=core::mem::ManuallyDrop::new(Publisher::new(state.size)?);let child=duplicate(publisher.handle,RIGHT_READ)?;','terminal_partial_copy_failure','TERMINAL'),
]
for variant in variants:
 name=variant[0]if variant else'production';source=text
 if variant:
  key=variant[4]if len(variant)>4 else'CHILD_ENDPOINTS'
  original=paths[key].read_text();assert original.count(variant[1])==1,name
  changed=a.work/(name+'.rs');changed.write_text(original.replace(variant[1],variant[2],1));source=source.replace(str(paths[key]),str(changed))
  if key=='TERMINAL':(a.work/'terminal_wire.rs').write_bytes(paths['TERMINAL_WIRE'].read_bytes())
 rust=a.work/(name+'-fixture.rs');rust.write_text(source);binary=a.work/name
 compiled=subprocess.run(['rustc','+1.95.0','--edition=2024','--test',str(rust),'--extern','absd_broker='+str(a.work/'libabsd_broker.rlib'),'-o',str(binary)],capture_output=True,text=True);(a.work/(name+'.compile.log')).write_text(compiled.stdout+compiled.stderr)
 if compiled.returncode:raise RuntimeError(name+' did not compile')
 command=[str(binary),'--test-threads=1']+([variant[3]]if variant else[]);run=subprocess.run(command,capture_output=True,text=True,timeout=20);(a.work/(name+'.run.log')).write_text(run.stdout+run.stderr)
 if variant:
  if run.returncode!=101 or 'panicked at'not in run.stdout+run.stderr:raise RuntimeError(name+' was not assertion-rejected')
  print('RED '+name+': actual deferred ownership control rejected',flush=True)
 else:
  if run.returncode:raise RuntimeError('actual deferred ownership failed')
  print('PASS actual deferred session/foreground/network/terminal ownership',flush=True)
