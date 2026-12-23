#!/usr/bin/env python3
"""Actual scheduler/table/self-test consumers; substitute loader/process/IPC endpoints only."""
from pathlib import Path
import argparse,subprocess,json,hashlib,tempfile,sys,re
ROOT=Path(__file__).resolve().parents[1]
def block(s,m):
 a=s.index(m);b=s.index('{',a);end=b+1;depth=1
 while depth:depth+=(s[end]=='{')-(s[end]=='}');end+=1
 return s[a:end]
def main():
 parser=argparse.ArgumentParser();parser.add_argument('--work',type=Path);a=parser.parse_args()
 if a.work is None:
  with tempfile.TemporaryDirectory(prefix='absd-capacity-selftests-')as temp:
   subprocess.run([sys.executable,__file__,'--work',str(Path(temp)/'proof')],check=True)
  return
 work=a.work;work.mkdir(exist_ok=False,parents=True)
 hashes={}
 def source(name):
  text=(ROOT/name).read_text()
  hashes[name]=hashlib.sha256(text.encode()).hexdigest();return text
 for name,dest in [('src/fsd_escrow.rs','fsd_escrow.rs'),('src/object.rs','object.rs'),('src/handle.rs','handle.rs'),('abi/src/syscall.rs','abi.rs'),('abi/src/program.rs','program.rs'),('abi/src/restart_budget.rs','restart_budget.rs')]: (work/dest).write_text(source(name))
 sched=source('src/sched.rs');catalog=source('src/user_program.rs');calls=source('src/syscalls.rs');suite=source('user/src/init_suite.rs');hostile=source('user/src/test_init/hostile_probe.rs');multi=source('user/src/bin/multi_handle.rs');fuzz=source('user/src/test_init/fuzz.rs');cell=source('user/src/bin/cell.rs')
 # Transfer is owned by HandleTable now: import the real type rather than
 # extracting a second layout from the scheduler's historical location.
 binding=source('src/process/session.rs')
 (work/'binding.rs').write_text('#[derive(Clone,Copy,Debug,Eq,PartialEq)]'+block(binding,'pub enum SpawnBinding'))
 enum=block(sched,'pub enum SpawnError')
 selected='#[derive(Clone,Copy,Debug)]\n'+enum+'\npub use crate::handle::Transfer;\n'+'\n'+block(sched,'impl SpawnError')+'\n'+block(catalog,'pub const fn uses_multi_start(')+'\n'+block(sched,'pub unsafe fn spawn_many_copy(')+'\n'+block(sched,'unsafe fn spawn_transferred(')
 (work/'sched.rs').write_text('use crate::{handle::Object,syscall::*,spawn_from,lookup,init_entry,SpawnBinding,CreationRight};\n'+selected)
 method=block(suite,'fn verify_multi_handle_spawn(');name='let maximum ='if 'let maximum ='in method else'let exhaust =';start=method.index(name);end=method.index('    let second',start)
 smoke='fn smoke_vector()->Result<(), &\'static str>{let cell=Cell::from_raw(unsafe{PARENT_CELL});\n'+method[start:end]+'\nOk(())}\n'
 selected=block(cell,'fn run(').replace('fn run(','fn cell_run(',1)+'\n'+re.search(r'const OBJECT_CAPACITY_CYCLES: usize = \d+;',suite).group()+'\n'+block(calls,'unsafe fn handle_error(')+'\n'+'mod sys_cell {use crate::{table,cells,stats,count_handle_refusal,release_object,handle_error,Object};use crate::handle::{RIGHT_READ,RIGHT_WRITE};use crate::syscall::{ERROR_TOO_MANY_HANDLES,ERROR_NO_MEMORY};pub unsafe fn call(current:usize,value:u64)->i64{unsafe{syscall_cell_create(current,value)}}'+block(calls,'unsafe fn syscall_cell_create(')+'}'+'\n'+block(suite,'fn verify_object_capacity(')+'\n'+block(calls,'unsafe fn count_handle_refusal(')+'\nmod sys_pipe {use crate::{table,pipes,stats,count_handle_refusal,release_object,handle_error,Object};use crate::handle::{RIGHT_READ,RIGHT_WRITE};use crate::syscall::{ERROR_TOO_MANY_HANDLES,ERROR_NO_MEMORY};pub unsafe fn call(current:usize)->i64{unsafe{syscall_pipe_create(current)}}'+block(calls,'unsafe fn syscall_pipe_create(')+'}\n'+block(hostile,'fn objects_exhausted(')+'\n'+block(multi,'fn main(').replace('fn main(','fn multi_main(',1)+'\n'+smoke
 method=block(fuzz,'fn verify_spawn_handle_fuzz(');start=method.index('let maximum =');end=method.index('    if cell.read()',start)
 fuzz_vector="fn fuzz_vector()->Result<(), &'static str>{let cell=Cell::from_raw(unsafe{PARENT_CELL});let console=Console;fn expect_exit(c:Child,status:i32)->Result<(), &'static str>{crate::expect_exit(c,status,\"fuzz maximum child outcome\")}\n"+method[start:end]+"\nOk(())}\n"
 selected+='\n'+fuzz_vector
 selected+='\n'+block(source('user/src/bin/broker_child.rs'),'fn pipe_hold(')
 selected+='\nmod broker_pressure {use crate::*; use crate::broker_pressure_fixture::*;'+block(source('user/src/bin/broker_probe.rs'),'fn pipe_pressure(').replace('fn pipe_pressure(', 'pub(super) fn pipe_pressure(', 1)+'}'

 init=source('user/src/init_broker.rs');wire=source('user/src/broker.rs')
 roles='\n'.join(re.findall(r'^pub const (?:ROLE_[A-Z_]+|MAX_REQUEST_BYTES|MAX_STARTUP_BYTES):[^;]+;',wire,re.M))
 # Execute the actual start -> open_channel -> pipe_pair refusal/cleanup path.
 types='#[derive(Clone,Copy)]'+block(init,'struct Slot {')+block(init,'impl Slot {')+block(init,'struct Requester {')+block(init,'impl Requester {')+'#[derive(Clone,Copy)]'+block(init,'struct Brokered {')+block(init,'impl Brokered {')+'#[derive(Default,Clone,Copy)]'+block(init,'pub struct Stats {')+block(init,'struct Broker {')
 static=init[init.index('static mut BROKER:'):init.index('fn broker()')]
 actual=types+static+''.join(block(init,m) for m in ['fn broker()', 'fn pipe_pair()', 'pub struct ChannelEnds {','impl ChannelEnds {','fn open_channel(', 'struct Rule<', 'fn start('])
 setup='use crate::*;'+roles+'const MAX_REQUESTERS:usize=4;const MAX_SLOTS:usize=4;const MAX_BROKERED:usize=8;const MAX_FIXED_ARGS:usize=16;const CHANNEL_HANDLES:usize=14;mod program{pub const NAMES:[&str;1]=["owner-3"];}\n'
 stubs='\n fn slots_for(_: &str)->Result<Option<usize>,&\'static str>{Ok(Some(1))}\n fn startup_record(_: &mut[u8],_: &[(u8,u8)],_: &[u8])->Option<usize>{panic!("unreached startup delivery")}\n fn append_env(_: &mut[u8],_:usize,_:&str)->Option<usize>{panic!("unreached environment")}\n fn set_owner(_:usize,_:Child){panic!("unreached owner commit")}\n fn discard_requester(_:usize){panic!("unreached post-spawn abort")}\n struct Info{pid:u64}fn info(_:Option<Child>)->Result<Info,Error>{panic!("unreached child info")}\n static mut FIRST_CREATED:usize=0;\n fn close(h:u64)->Result<(),Error>{\n  if unsafe{crate::broker_pressure_fixture::LEAK && CREATED.get(FIRST_CREATED)==Some(&h)}{return Ok(());}\n  crate::close(h)\n }\n pub fn nested_refusal()->bool{\n  unsafe{FIRST_CREATED=CREATED.len();}\n  let parent=unsafe{std::mem::replace(&mut table().entries[0].handles,HandleTable::new(99))};\n  let rule=Rule{requester:"worker",path:"/owners/nest",program:0,block:false,free:0,fixed:["";MAX_FIXED_ARGS],fixed_count:0};\n  let result=start(0,2,&rule,&[]);\n  let init=unsafe{std::mem::replace(&mut table().entries[0].handles,parent)};\n  assert_eq!(result,Err("broker pipe"));\n  if !unsafe{crate::broker_pressure_fixture::LEAK}{assert_eq!(init.live_count(),0,"real init start leaked handles");}\n  assert!(!broker().requesters.iter().any(|r|r.active));\n  true\n }\n'
 selected+='\nmod actual_init {'+setup+actual+stubs+'}\n'
 (work/'consumers.rs').write_text(selected)
 code=(ROOT/'tests/fixtures/capacity_selftests.rs.in').read_text()
 code=code.replace('extern crate self as absd_abi;', ''.join(f'#[path=\"{ROOT}/src/{file}.rs\"]pub mod {module};' for module,file in [('keyboard','keyboard'),('keyboard_control','keyboard_control_types'),('usb_keyboard','usb_keyboard'),('xhci_ring','xhci_ring')]))
 hashes['tests/fixtures/capacity_selftests.rs.in']=hashlib.sha256(code.encode()).hexdigest()
 for file in ['src/keyboard.rs','src/keyboard_control_types.rs','src/usb_keyboard.rs','src/xhci_ring.rs','abi/src/lib.rs','abi/src/keyboard.rs']:
  source(file)
 hashes['scripts/test-capacity-selftests.py']=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
 (work/'main.rs').write_text(code)
 (work/'SOURCE.json').write_text(json.dumps({'revision':subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(),'files':hashes,'scope':'Actual scheduler entry classifier/copy path, HandleTable/PipeTable/pipe_create and probe consumers; loader/process/IPC endpoints substituted'},indent=2)+'\n')
 subprocess.run(['rustc','+1.95.0','--edition=2024','--crate-name=absd_abi','--crate-type=rlib',str(ROOT/'abi/src/lib.rs'),'-o',str(work/'libabsd_abi.rlib')],check=True)
 run=subprocess.run(['rustc','+1.95.0','--edition=2024','-A','warnings',str(work/'main.rs'),'--extern','absd_abi='+str(work/'libabsd_abi.rlib'),'-o',str(work/'proof')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT);(work/'compile.log').write_bytes(run.stdout)
 if run.returncode:print(run.stdout.decode());raise SystemExit(run.returncode)
 rows=[]
 for case in ['smoke','fuzz-vector','pipes','pipes-global','vector-negatives','object-accounting','vector-accounting','cell-accounting','inspector-multi-start','broker-pressure','broker-pressure-leak','broker-pressure-bad-ready','broker-holder']:
  run=subprocess.run([str(work/'proof'),case],stdout=subprocess.PIPE,stderr=subprocess.STDOUT);(work/(case+'.log')).write_bytes(run.stdout);rows.append({'case':case,'status':run.returncode,'output':run.stdout.decode()})
 (work/'RESULTS.json').write_text(json.dumps(rows,indent=2)+'\n');print(json.dumps(rows,indent=2))
 if any(row['status']for row in rows):raise SystemExit(1)
if __name__=='__main__':main()
