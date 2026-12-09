#!/usr/bin/env python3
"""Execute actual button/serial routing functions with a bounded progress/I/O seam.

No PM1, UART hardware, guest or persistence is exercised. Button poll and TX
algorithms are unchanged; this checks last-chance delivery ordering only.
"""
import argparse
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--work',type=Path,required=True)
parser.add_argument('--acpi-source',type=Path,default=ROOT/'src/acpi_boot.rs')
args=parser.parse_args();work=args.work.resolve();work.mkdir(parents=True,exist_ok=True)
def function(path,signature):
    text=path.read_text();start=text.index(signature)
    return text[start:text.index('\n}\n',start)+3]
serial=ROOT/'src/serial.rs'
functions='\n'.join(function(serial,sig) for sig in ('pub fn write(', 'pub fn byte_out(', 'pub(crate) fn emergency_presentation(', 'pub(crate) fn emergency_line('))
button=function(args.acpi_source,'pub fn button_progress(')
exit_source=function(ROOT/'src/main.rs','pub(crate) fn exit_qemu(')
assert exit_source.splitlines()[1].strip()=='serial::emergency_presentation();', 'update terminal stop adapter if its production prefix changes'
constants='\n'.join(line for line in (ROOT/'src/power_button.rs').read_text().splitlines()
                    if line.startswith(('pub const SOURCE:', 'pub const REQUEST:')))
source=r'''
extern crate self as absd_kernel;
use std::sync::{Mutex,atomic::{AtomicBool,AtomicU32,Ordering}};
static UART:Mutex<Vec<u8>>=Mutex::new(Vec::new());
static RETAINED:Mutex<Vec<u8>>=Mutex::new(Vec::new());
static OFFERS:Mutex<Vec<Vec<u8>>>=Mutex::new(Vec::new());
static STOP:AtomicU32=AtomicU32::new(u32::MAX);
mod kernel_log {
    pub struct Log;pub static LOG:Log=Log;
    pub fn timestamp(t:u64)->Option<u64>{Some(t)}
    impl Log {
        pub fn byte(&self,b:u8,_:Option<u64>){crate::RETAINED.lock().unwrap().push(b);}
        pub fn emit(&self,_:&[u8],_:u32,_:Option<u64>,bytes:&[u8],_:u32){crate::OFFERS.lock().unwrap().push(bytes.to_vec());}
    }
}
mod power_button {CONSTANTS}
mod sched {pub fn now()->u64{100_000}}
mod kernel_lock {pub fn cycles()->u64{42}}
mod serial {
    use std::sync::atomic::{AtomicBool,Ordering};
    static MANAGED_PRESENTATION:AtomicBool=AtomicBool::new(false);
    pub fn set(managed:bool){MANAGED_PRESENTATION.store(managed,Ordering::Release)}
    pub fn managed()->bool{MANAGED_PRESENTATION.load(Ordering::Acquire)}
    pub fn display_byte_out(b:u8){crate::UART.lock().unwrap().push(b)}
    // The paced screen queue is outside this routing check (B3; serial-tx
    // case button-fallback-screen covers it).
    fn abandon_screen_backlog(){}
    fn pacing_transition(){}
    SERIAL_FUNCTIONS
}
use serial::write;
struct ButtonIo;
struct Progress {first:bool,offer:bool,expired:bool}
struct Button;
impl Button {fn pass(&mut self,_:&mut ButtonIo,_:u64,_:u64)->Progress{
    let case=std::env::args().nth(1).unwrap();
    Progress{first:case.ends_with("event"),offer:case.ends_with("event"),expired:case.ends_with("timeout")}
}}
static BUTTON_ARMED:AtomicBool=AtomicBool::new(true);
static mut BUTTON:Option<Button>=Some(Button);
#[derive(Debug)]struct Stopped;
// Existing exit_qemu starts by restoring emergency presentation. Remaining
// stop/drain effects are replaced by a terminal marker, never hardware I/O.
fn exit_qemu(code:u32)->!{serial::emergency_presentation();STOP.store(code,Ordering::Relaxed);std::panic::panic_any(Stopped)}
BUTTON_FUNCTION
fn main(){
    let case=std::env::args().nth(1).unwrap();
    let managed=!case.starts_with("headless");
    serial::set(managed);
    let armed=!case.starts_with("unarmed");BUTTON_ARMED.store(armed,Ordering::Release);
    std::panic::set_hook(Box::new(|info|{if !info.payload().is::<Stopped>(){eprintln!("{info}");}}));
    if let Err(error)=std::panic::catch_unwind(button_progress){
        assert!(error.is::<Stopped>(),"unexpected producer panic");
    }
    let expired=case.ends_with("timeout")&&armed;
    let event=case.ends_with("event")&&armed;
    let expected=if expired{b"ACPI POWER BUTTON outcome=unclean reason=lifecycle-timeout fallback=stop\n".as_slice()}
                 else if event{b"ACPI POWER BUTTON event=fixed request=halt\n".as_slice()}else{b""};
    let uart=UART.lock().unwrap();let retained=RETAINED.lock().unwrap();
    assert_eq!(retained.as_slice(),expected,"retained producer output");
    let visible=expired||!managed;
    assert_eq!(uart.as_slice(),if visible{expected}else{b""},"UART delivery before failed stop");
    assert_eq!(serial::managed(),managed&&!expired,"ordinary managed ownership must survive");
    assert_eq!(STOP.load(Ordering::Relaxed),if expired{1}else{u32::MAX});
    assert_eq!(OFFERS.lock().unwrap().len(),if event{1}else{0});
    println!("PASS {case} retained={} uart={} stop={}",retained.len(),uart.len(),STOP.load(Ordering::Relaxed));
}
'''.replace('SERIAL_FUNCTIONS',functions).replace('BUTTON_FUNCTION',button).replace('CONSTANTS',constants)
(work/'routing.rs').write_text(source);binary=work/'routing'
subprocess.run(['rustc','+1.98.0','--edition=2024','-Awarnings',str(work/'routing.rs'),'-o',str(binary)],check=True)
rows=[]
for case in ('managed-timeout','headless-timeout','managed-event','headless-event','managed-idle','unarmed-timeout'):
    p=subprocess.run([str(binary),case],capture_output=True,text=True,timeout=5)
    rows.append(dict(case=case,rc=p.returncode,stdout=p.stdout,stderr=p.stderr,passed=p.returncode==0))
(work/'RESULTS.json').write_text(json.dumps(rows,indent=2)+'\n')
for row in rows:print(('PASS' if row['passed'] else 'FAIL'),row['case'])
assert all(row['passed'] for row in rows),rows
