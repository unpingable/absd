#!/usr/bin/env python3
"""Execute case7's real probe body with real host pipe aliases at its wait boundary.

Only broker replies, syscalls and sleep are adapted. This proves output EOF
setup, not native scheduling, init's timeout outcome or child reclamation.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--work', type=Path, required=True)
parser.add_argument('--probe-source', type=Path, default=ROOT/'user/src/bin/broker_probe.rs')
args = parser.parse_args()
work = args.work.resolve(); work.mkdir(parents=True, exist_ok=True)
source = args.probe_source.read_text()
body = source.split('        7 => {', 1)[1].split('        8 =>', 1)[0].rsplit('}', 1)[0]
broker = (ROOT/'user/src/broker.rs').read_text()
role = broker.split('    pub fn role(', 1)[1].split('    pub fn args(', 1)[0].rsplit('}', 1)[0]
role = 'pub fn role(' + role + '}'
u16_start = broker.index('fn u16_at(')
u16_helper = broker[u16_start:broker.index('\n}\n',u16_start)+3]
constants = '\n'.join(next(line.replace('pub const ', 'const ', 1) for line in broker.splitlines()
                           if line.startswith('pub const '+name+':'))
                      for name in ('ROLE_STDOUT','ROLE_STDERR','REPLY_STARTED'))
prelude = r'''
extern crate self as absd_user;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
unsafe extern "C" {fn close(fd:i32)->i32; fn read(fd:i32,buffer:*mut u8,len:usize)->isize; fn write(fd:i32,buffer:*const u8,len:usize)->isize;}
mod sys {
    unsafe extern "C" {pub fn close(fd:i32)->i32;}
}
static SLEPT:AtomicBool=AtomicBool::new(false);
#[derive(Clone,Copy)]struct Console(u64);
impl Console {fn raw(self)->u64{self.0}}
#[macro_export]macro_rules! cprintln {($console:expr,$($args:tt)*)=>{{
    let text=format!("{}\n",format_args!($($args)*));
    unsafe{write($console.raw() as i32,text.as_ptr(),text.len())};
    Ok::<(),()>(())
}};}
// The production close consumer is adapted only to the real host close syscall.
fn host_close(handle:u64)->Result<(),()> {
    if std::env::var("FAIL_CLOSE").ok().as_deref()==Some(&handle.to_string()){return Err(());}
    if unsafe{sys::close(handle as i32)}==0{Ok(())}else{Err(())}
}
ROLE_CONSTANTS
struct Channel;
impl Channel {
    fn send(&self,_:u8,_:&[u8],_:&[&[u8]])->Result<(),()>{Ok(())}
    fn next_reply(&self)->Result<(u8,u8,u64,u64),()>{Ok((REPLY_STARTED,0,0,0))}
}
struct Startup<'a>{record:&'a[u8]}
U16_HELPER
impl Startup<'_>{ROLE_METHOD}
fn sleep(ticks:u64){
    assert_eq!(ticks,1_000_000);
    for name in ["OUTPUT_READER","ERROR_READER"] {
        let Ok(value)=std::env::var(name) else{continue};
        let fd:i32=value.parse().unwrap();let mut bytes=[0u8;256];
        loop {
            let count=unsafe{read(fd,bytes.as_mut_ptr(),bytes.len())};
            assert!(count>=0,"writer alias remains live at fixture wait: {}",std::io::Error::last_os_error());
            if count==0{break;}
        }
    }
    SLEPT.store(true,Ordering::Relaxed);
    println!("HOST COLLECTION EOF before fixture wait");
}
fn fixture(console:Console,handles:&[u64],startup:&Startup<'_>,channel:&Channel)->i32{
CASE_BODY
}
fn main(){
    let handles:Vec<u64>=std::env::args().skip(1).map(|v|v.parse().unwrap()).collect();
    let mut gate=[0];std::io::stdin().read_exact(&mut gate).unwrap();
    let record:Vec<u8>=if std::env::var_os("MISSING_ROLE").is_some(){vec![0,0,0,0,0,0,0,0,1,0,ROLE_STDOUT,1]}else{vec![0,0,0,0,0,0,0,0,2,0,ROLE_STDOUT,1,ROLE_STDERR,2]};
    let status=fixture(Console(handles[0]),&handles,&Startup{record:&record},&Channel);
    println!("fixture-status={status} waited={}",SLEPT.load(Ordering::Relaxed));
    std::process::exit(status);
}
'''
# Close must be a Rust function at the exact production call path.
prelude = prelude.replace('fn close(fd:i32)->i32; ', '')
prelude = prelude.replace('fn host_close(handle:u64)', 'pub fn close(handle:u64)')
code = (prelude.replace('ROLE_METHOD', role).replace('CASE_BODY', body)
        .replace('ROLE_CONSTANTS', constants).replace('U16_HELPER', u16_helper))
program = work/'probe'; (work/'probe.rs').write_text(code)
subprocess.run(['rustc','+1.95.0','--edition=2024','-Awarnings',str(work/'probe.rs'),'-o',str(program)],check=True)
results=[]
for name,separate,missing,failed in [('shared-output',False,False,False),('separate-stderr',True,False,False),
                                    ('missing-role',False,True,False),('failed-close',False,False,True)]:
    out_read,out_write=os.pipe2(os.O_NONBLOCK)
    console=os.dup(out_write);stdout=os.dup(out_write)
    if separate:err_read,stderr=os.pipe2(os.O_NONBLOCK)
    else:err_read=None;stderr=os.dup(out_write)
    os.close(out_write)
    env={**os.environ,'OUTPUT_READER':str(out_read)}
    if err_read is not None:env['ERROR_READER']=str(err_read)
    if missing:env['MISSING_ROLE']='1'
    if failed:env['FAIL_CLOSE']=str(stdout)
    fds=[console,stdout,stderr,out_read]+([err_read] if err_read is not None else [])
    process=subprocess.Popen([str(program),str(console),str(stdout),str(stderr)],stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,pass_fds=fds)
    for fd in [console,stdout,stderr]:os.close(fd)
    try: output,errors=process.communicate(b'x',timeout=10)
    finally:
        os.close(out_read)
        if err_read is not None:os.close(err_read)
    positive=not missing and not failed
    passed=(process.returncode==0 and b'HOST COLLECTION EOF before fixture wait' in output) if positive else (
        process.returncode==(81 if missing else 82) and b'HOST COLLECTION EOF before fixture wait' not in output)
    results.append(dict(case=name,rc=process.returncode,stdout=output.decode(),stderr=errors.decode(),passed=passed))
(work/'RESULTS.json').write_text(json.dumps(results,indent=2)+'\n')
for row in results:print(('PASS' if row['passed'] else 'FAIL'),row['case'])
assert all(row['passed'] for row in results),results
