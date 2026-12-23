#!/usr/bin/env python3
"""Actual Document cancellation handoff; host child/network primitives only."""
import argparse,hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def item(source,marker):
 start=source.index(marker);end=source.index('{',start)+1;depth=1
 while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
 return source[start:end]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True);p.add_argument('--mutants',action='store_true');a=p.parse_args();a.work.mkdir(parents=True,exist_ok=True)
path=ROOT/'served/src/document.rs';source=path.read_text();native=source[source.index('pub mod native'):];cancel=item(native,'            if cancel {').replace('use std::os::absd::process::ChildExt;','')
completion_start=native.index('pub struct Completion');completion_decl=native[completion_start:native.index(';',completion_start)+1]
fixture=ROOT/'tests/fixtures/document_endings.rs.in';code=fixture.read_text().replace('@CANCEL@',cancel).replace('@STATE@',item(native,'struct State')).replace('@COMPLETION@',completion_decl+'\n'+item(native,'impl Completion')).replace('@HANDOFF@',item(native,'pub fn take_cancelled('))
(a.work/'SOURCE.json').write_text(json.dumps({'scope':__doc__,'sources':{str(f):hashlib.sha256(f.read_bytes()).hexdigest()for f in[path,fixture,Path(__file__)]},'cancel_sha256':hashlib.sha256(cancel.encode()).hexdigest()},indent=2)+'\n')
cases=[('production',code,0)]
if a.mutants:
 for name,anchor,replacement in [('reaps-before-cohort','if absd_runtime::fsd::private_channel_active(){return;}','if false && absd_runtime::fsd::private_channel_active(){return;}'),('hands-off-uncancelled-child','!active.state.borrow().cancel ||','false ||'),('publishes-outcome-before-reap','Some((child,binding,Completion(active.state.clone())))','active.state.borrow_mut().exit=Some(conn::Exit::Code(0));Some((child,binding,Completion(active.state.clone())))'),('handoff-without-network-fence','if let Some(channel)=active.channel.as_mut(){channel.revoke(stack);}','')]:
  assert code.count(anchor)==1,name;cases.append((name,code.replace(anchor,replacement,1),101))
for name,variant,expected in cases:
 path=a.work/(name+'.rs');binary=a.work/name;path.write_text(variant)
 compiled=subprocess.run(['rustc','+1.95.0','--edition=2024','--test',str(path),'-o',str(binary)],capture_output=True,text=True);(a.work/(name+'.compile.log')).write_text(compiled.stdout+compiled.stderr)
 if compiled.returncode:raise RuntimeError(name+' Document consumer did not compile')
 run=subprocess.run([str(binary),'--test-threads=1'],capture_output=True,text=True);(a.work/(name+'.run.log')).write_text(run.stdout+run.stderr)
 if run.returncode!=expected:raise RuntimeError(name+' Document cancellation consumer failed')
 if expected:
  assert 'panicked at'in run.stdout+run.stderr;print('RED '+name+': actual Document custody rejects altered transition')
 else:print('PASS actual Document cancellation defers original child to cohort owner')
