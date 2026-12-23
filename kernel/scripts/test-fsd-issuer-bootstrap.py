#!/usr/bin/env python3
"""Run actual init argv/record producers against the platform's real decoders."""
from pathlib import Path
import argparse, hashlib, json, re, subprocess
ROOT = Path(__file__).resolve().parents[1]
def item(source, marker):
    start=source.index(marker); end=source.index('{',start)+1; depth=1
    while depth:
        depth += (source[end]=='{')-(source[end]=='}'); end += 1
    return source[start:end]
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--platform',type=Path,required=True)
p.add_argument('--work',type=Path,required=True)
p.add_argument('--mutants',action='store_true')
a=p.parse_args(); a.work.mkdir(parents=True,exist_ok=False)
init=(ROOT/'user/src/bin/init.rs').read_text()
user=(ROOT/'user/src/lib.rs').read_text()
wire=(ROOT/'user/src/broker.rs').read_text()
body=item(init,'fn spawn_file_server(')
body=body[body.index('    let mut record ='):body.index('    startup_writer\n')]
source='''extern crate self as absd_user;
use std::fmt::Write;
use std::sync::{Mutex,atomic::{AtomicI64,Ordering}};
const MAX_WRITE:usize=256;
const LOGD_PRESENT:bool=true;
const MAINTENANCE_INSPECTOR_PRESENT:bool=true;
const FSD_ACCOUNTED:bool=@ACCOUNTED@;
static mut MAINTENANCE_TARGET:u64=1;
static mut LOCAL_FENCE:bool=false;
fn served()->bool{true}
#[derive(Clone,Copy)]enum FsdFixture{None,ExitOnNotice,HangOnNotice}
static CALLS:Mutex<Vec<[u64;4]>>=Mutex::new(Vec::new());
static QUERY:AtomicI64=AtomicI64::new(0);
unsafe fn syscall3(number:u64,a:u64,b:u64,c:u64)->i64{
 let mut calls=CALLS.lock().unwrap();calls.push([number,a,b,c]);
 if number==syscall::SYS_FSD_ISSUER_MINT{return QUERY.load(Ordering::Relaxed);}
 assert_eq!(number,syscall::SYS_PIPE_CREATE);calls.len()as i64+100
}
#[derive(Clone,Copy)]struct Console(u64);impl Console{fn raw(self)->u64{self.0}}
#[derive(Debug)]struct Error;impl Error{fn from_code(_:i64)->Self{Self}}
struct Pipe(u64);impl Pipe{fn raw(&self)->u64{self.0}fn from_raw(n:u64)->Self{Self(n)}fn create()->Result<Self,Error>{Ok(Self(unsafe{syscall3(16,0,0,0)}as u64))}}
const RIGHT_READ:u64=1;const RIGHT_WRITE:u64=2;
fn duplicate(handle:u64,rights:u64)->Result<u64,Error>{Ok(handle*4+rights)}fn close(_:u64)->Result<(),Error>{Ok(())}
'''
source+='#[path='+json.dumps(str(ROOT/'abi/src/syscall.rs'))+']pub mod syscall;\n'
source+='#[path='+json.dumps(str(ROOT/'abi/src/program.rs'))+']mod program;\nuse program::restart_budget;\nmod absd_abi{pub use crate::syscall;}\n'
for name in ['FSD_CHANNELS','STANDBY_CHANNELS','STANDBY_CHANNEL','MAINTENANCE_CHANNELS','MAINTENANCE_CHANNEL','LOGD_CHANNEL_INDEX','FSD_TOTAL_CHANNELS','ACCOUNTED_CLIENT_ARGS']:
    source+=re.search(r'^const '+name+r'\s*:[^;]+;',init,re.M).group()+'\n'
# The kernel's FsdControl quota and activation count are one constant; init's
# control-class pipes must equal it, or accounted init fails at its third.
kobject=(ROOT/'src/object.rs').read_text();kenroll=(ROOT/'src/fsd_enrollment.rs').read_text()
assert kobject.count('PipeClass::FsdControl => FSD_CONTROL_PIPE_COUNT,')==1,'kernel FsdControl quota must use FSD_CONTROL_PIPE_COUNT'
assert kenroll.count('pipes.charged(control) != crate::object::FSD_CONTROL_PIPE_COUNT')==1,'profile activation must use FSD_CONTROL_PIPE_COUNT'
source+=re.search(r'^pub\(crate\) const FSD_CONTROL_PIPE_COUNT\s*:[^;]+;',kobject,re.M).group().removeprefix('pub(crate) ')+'\n'
source+='mod fsd_escrow{'+item((a.platform/'runtime/src/fsd_escrow.rs').read_text(),'pub fn startup_issuer')+'}\n'
for marker in ['fn accounted_bootstrap(','fn service_pipe(','fn split_pipe_class(']:source+=item(init,marker)+'\n'
channels=item(init,'fn run_durable_fsd(')
channels=channels[channels.index('let mut server ='):channels.index("    // A served boot's two essential services")]
source+='fn actual_channels(console:Console)->Result<(),&\'static str>{'+channels+'\nOk(())}\n'
for marker in ['pub struct LineBuffer','impl LineBuffer','impl core::fmt::Write for LineBuffer']:
    source+=item(user,marker)+'\n'
source+=next(line for line in wire.splitlines() if line.startswith('pub const STARTUP_MAGIC:'))+'\n'
source+='\n'.join(re.findall(r'^pub const ROLE_[A-Z_]+:[^;]+;',wire,re.M))+'\n'
source+=item(wire,"pub struct Writer<'a>")+'\n'+item(wire,"impl<'a> Writer<'a>")+'\n'+item(wire,'pub fn startup_record(')+'\n'
source+=item(wire,'pub fn logd_startup_record(')+'\n'+item(wire,'pub fn logd_startup_record_args(')+'\n'
source+='fn actual_record(issuer:i64,fixture:FsdFixture,resume_local:bool,roles:&[(u8,u8)])->Result<Vec<u8>,&\'static str>{let role_count=roles.len();\n'+body+'\nOk(record[..length].to_vec())}\n'
source+='''fn main(){
 if FSD_ACCOUNTED{
  for query in [-38,1]{CALLS.lock().unwrap().clear();QUERY.store(query,Ordering::Relaxed);assert!(accounted_bootstrap(program::INIT_MODE_SERVED_FSD).is_err());assert_eq!(CALLS.lock().unwrap().len(),1,"unsupported query must precede allocation");}
  CALLS.lock().unwrap().clear();assert!(accounted_bootstrap(program::INIT_MODE_SUITE).is_err());assert!(CALLS.lock().unwrap().is_empty());
 }
 CALLS.lock().unwrap().clear();QUERY.store(syscall::FSD_BOOTSTRAP_V1,Ordering::Relaxed);accounted_bootstrap(program::INIT_MODE_SERVED_FSD).unwrap();actual_channels(Console(77)).unwrap();
 {let calls=CALLS.lock().unwrap();let pipes:Vec<_>=calls.iter().filter(|call|call[0]==16).collect();assert_eq!(pipes.len(),2*FSD_TOTAL_CHANNELS);
  if FSD_ACCOUNTED{assert_eq!(calls[0],[syscall::SYS_FSD_ISSUER_MINT,0,0,syscall::FSD_BOOTSTRAP_V1 as u64]);for(index,pipe)in pipes.iter().enumerate(){assert_eq!(pipe[1],77);assert_eq!(pipe[2],if index<4{1}else{0},"CONTROL and its standby are control-class");assert_eq!(pipe[3],syscall::FSD_BOOTSTRAP_V1 as u64);}
   assert_eq!(pipes.iter().filter(|pipe|pipe[2]==1).count(),FSD_CONTROL_PIPE_COUNT,"init's control-class pipes equal the kernel FsdControl quota");}
  else{assert!(pipes.iter().all(|pipe|pipe[1..]==[0,0,0]));}
 }
 let mut roles=vec![(ROLE_BLOCK,1)];
 for channel in 0..FSD_TOTAL_CHANNELS as u8 {roles.push((ROLE_FS_REQUEST,2+2*channel));roles.push((ROLE_FS_REPLY,3+2*channel));}
 roles.extend([(ROLE_STDOUT,2+2*FSD_TOTAL_CHANNELS as u8),(ROLE_STDERR,3+2*FSD_TOTAL_CHANNELS as u8)]);
 assert_eq!(FSD_TOTAL_CHANNELS,if FSD_ACCOUNTED{4}else{21});
 for issuer in [1,i64::MAX] {for fixture in [FsdFixture::None,FsdFixture::ExitOnNotice,FsdFixture::HangOnNotice] {
  for (local,resume_local,expected) in [(false,false,"--storage-fence=none"),(true,false,"--checked-local"),(true,true,"--resume-local")] {
  unsafe{LOCAL_FENCE=local;}
  let bytes=actual_record(issuer,fixture,resume_local,&roles).unwrap();
  let startup=absd_broker::parse_startup(&bytes,5+2*FSD_TOTAL_CHANNELS).unwrap();
  let args:Vec<_>=startup.args().map(|arg|std::str::from_utf8(arg).unwrap()).collect();
  assert_eq!(args.contains(&"--fsd-leases=v1"),FSD_ACCOUNTED);
  assert!(args.contains(&format!("--logger-channel={LOGD_CHANNEL_INDEX}").as_str()));
  assert!(args.contains(&format!("--maintenance-channel={MAINTENANCE_CHANNEL}").as_str()));
  assert!(args.contains(&format!("--recovery-budget-period={}",restart_budget::SERVED.period).as_str()));
  assert_eq!(args.contains(&format!("--standby-channel={STANDBY_CHANNEL}").as_str()),FSD_ACCOUNTED,"the standby pair is named only in the accounted profile");
  let fences:Vec<_>=args.iter().copied().filter(|arg| matches!(*arg,"--storage-fence=none"|"--checked-local"|"--resume-local")).collect();
  assert_eq!(fences,[expected]);
  assert_eq!(fsd_escrow::startup_issuer(args),Ok(Some(issuer as u64)));
  }
 }}
 let mut out=[0;128];let n=startup_record(&mut out,&[(ROLE_STDIN,1),(ROLE_FS_REQUEST,2),(ROLE_FS_REPLY,3)],ACCOUNTED_CLIENT_ARGS).unwrap();
 let parsed=absd_broker::parse_startup(&out[..n],5).unwrap();assert_eq!(parsed.args().collect::<Vec<_>>(),[b"--fsd-client=v1".as_slice()]);
 let n=logd_startup_record_args(&mut out,ACCOUNTED_CLIENT_ARGS).unwrap();let parsed=absd_broker::parse_startup(&out[..n],7).unwrap();assert_eq!(parsed.args().collect::<Vec<_>>(),[b"--fsd-client=v1".as_slice()]);
 let n=logd_startup_record(&mut out).unwrap();assert_eq!(absd_broker::parse_startup(&out[..n],7).unwrap().args().count(),0);
 println!("actual init argv/record -> actual broker parser -> runtime issuer parser: eighteen cases PASS");
}'''
files=[ROOT/'src/object.rs',ROOT/'src/fsd_enrollment.rs',ROOT/'user/src/bin/init.rs',ROOT/'user/src/lib.rs',ROOT/'user/src/broker.rs',ROOT/'abi/src/syscall.rs',ROOT/'abi/src/program.rs',ROOT/'abi/src/restart_budget.rs',a.platform/'broker/src/lib.rs',a.platform/'runtime/src/fsd_escrow.rs',Path(__file__)]
(a.work/'SOURCE.json').write_text(json.dumps({str(f):hashlib.sha256(f.read_bytes()).hexdigest()for f in files},indent=2)+'\n')
rustc=str(Path.home()/'.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc')
subprocess.run([rustc,'--edition=2024','--crate-name=absd_broker','--crate-type=rlib',str(a.platform/'broker/src/lib.rs'),'-o',str(a.work/'libabsd_broker.rlib')],check=True)
variants=[(mode,source.replace('@ACCOUNTED@',mode),0)for mode in ['false','true']]
if a.mutants:
    anchor = '        budget_period.as_bytes(),\n'
    assert source.count(anchor)==1
    variants.append(('missing-recovery-period',source.replace('@ACCOUNTED@','true').replace(anchor,'',1),101))
    for name,anchor,replacement in [('ignores-version','if version != absd_abi::syscall::FSD_BOOTSTRAP_V1','if false && version!=absd_abi::syscall::FSD_BOOTSTRAP_V1'),('unclassified-control','let class = if index == 0 || (STANDBY_CHANNELS == 1 && index == STANDBY_CHANNEL) {','let class = if false {'),('unclassified-standby','let class = if index == 0 || (STANDBY_CHANNELS == 1 && index == STANDBY_CHANNEL) {','let class = if index == 0 {'),('unnamed-standby','if STANDBY_CHANNELS == 1 {\n        let _ = write!(standby,','if false {\n        let _ = write!(standby,'),('kernel-control-quota','const FSD_CONTROL_PIPE_COUNT: usize = 4;','const FSD_CONTROL_PIPE_COUNT: usize = 2;'),('preminted-bank','if FSD_ACCOUNTED {\n    1\n} else {\n    1 + program::FILE_SERVER_SLOTS\n}','if FSD_ACCOUNTED{1 + program::FILE_SERVER_SLOTS}else{1 + program::FILE_SERVER_SLOTS}')]:
        assert source.count(anchor)==1,name
        variants.append((name,source.replace('@ACCOUNTED@','true').replace(anchor,replacement,1),101))
for mode,code,expected in variants:
    producer=a.work/('producer-'+mode+'.rs');producer.write_text(code)
    binary=a.work/('producer-'+mode)
    subprocess.run([rustc,'--edition=2024','-A','dead_code',str(producer),'--extern','absd_broker='+str(a.work/'libabsd_broker.rlib'),'-o',str(binary)],check=True)
    run=subprocess.run([str(binary)],capture_output=True,text=True);(a.work/(mode+'.log')).write_text(run.stdout+run.stderr)
    assert run.returncode==expected,(mode,run.returncode,run.stdout,run.stderr)
    if expected:assert 'panicked at'in run.stderr;print('RED '+mode+': actual init bootstrap refused altered transition')
    else:print(run.stdout,end='')
