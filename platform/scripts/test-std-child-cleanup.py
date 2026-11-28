#!/usr/bin/env python3
"""Execute patch-derived child cleanup with every stream-I/O boundary forbidden."""
from pathlib import Path
import argparse,hashlib,json,subprocess
ROOT=Path(__file__).resolve().parents[1]
def item(source,marker):
    start=source.index(marker);end=source.index('{',start)+1;depth=1
    while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
    return source[start:end]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True);p.add_argument('--mutants',action='store_true');a=p.parse_args();a.work.mkdir(parents=True,exist_ok=True)
patch=ROOT/'patches/rust-1.95.0-absd-std.patch';text=patch.read_text();section=text.split('+++ b/library/std/src/sys/process/absd.rs\n',1)[1].split('\ndiff --git ',1)[0]
source='\n'.join(line[1:]for line in section.splitlines()if line.startswith('+'))
methods='\n'.join(item(source,marker)for marker in ['pub fn request_end(','pub fn try_reap(','pub fn try_wait(','pub fn kill('])
fixture=ROOT/'tests/fixtures/std_child_cleanup.rs.in';proof=fixture.read_text().replace('@METHODS@',methods)
(a.work/'SOURCE.json').write_text(json.dumps({'scope':'Actual std patch-derived end-intent/exit-only reap methods; forbidden stream-I/O and controlled runtime hooks, no native scheduling proof','sha256':{str(f):hashlib.sha256(f.read_bytes()).hexdigest()for f in [patch,fixture,Path(__file__)]}},indent=2)+'\n')
cases=[('production',proof,0)]
if a.mutants:
    anchor='let (mut value, mut record) = (0i64, [0u64; 5]);';assert proof.count(anchor)==2
    cases += [('reap-drains-streams',proof.replace(anchor,'self.drain_to_end()?; '+anchor,1),101),('intent-becomes-sync',proof.replace('__absd_std_process_end_intent(self.slot)','__absd_std_process_kill(self.slot)',1),101)]
for name,code,expected in cases:
    rust=a.work/(name+'.rs');binary=a.work/name;rust.write_text(code)
    compiled=subprocess.run(['rustc','--edition=2024','--test',str(rust),'-o',str(binary)],capture_output=True,text=True);(a.work/(name+'.compile.log')).write_text(compiled.stdout+compiled.stderr)
    if compiled.returncode:raise RuntimeError(name+' did not compile')
    result=subprocess.run([str(binary),'--test-threads=1'],capture_output=True,text=True);(a.work/(name+'.log')).write_text(result.stdout+result.stderr)
    if result.returncode!=expected:raise RuntimeError(name+' unexpected exit '+str(result.returncode))
    if expected and 'panicked at'not in result.stdout+result.stderr:raise RuntimeError(name+' not assertion rejected')
    print(('RED 'if expected else 'GREEN ')+name,flush=True)
