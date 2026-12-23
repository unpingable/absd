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
functions='\n'.join(function(serial,sig) for sig in ('pub fn write(', 'pub fn byte_out(', 'fn byte_out_with(', 'pub(crate) fn emergency_presentation('))
# The production record of a stop's reason, in both adapters below.
stop_reason='static mut HIDDEN: absd_kernel::stop_reason::Hidden = absd_kernel::stop_reason::Hidden::EMPTY;\n'
assert stop_reason in serial.read_text()
stop_reason+='\n'.join(function(serial,sig) for sig in ('fn hidden(', 'pub(crate) fn hold_stop_reason('))
stop_module=f'#[path="{ROOT}/src/stop_reason.rs"] mod stop_reason;\n'
button=function(args.acpi_source,'pub fn button_progress(')
exit_source=function(ROOT/'src/main.rs','pub(crate) fn exit_qemu(')
stop=function(ROOT/'src/main.rs','fn exit_with_screen(')
retire=function(ROOT/'src/main.rs','fn retire_devices(')
assert stop.split('{',1)[1].strip().startswith('retire_devices();')
assert retire.splitlines()[1].strip()=='serial::emergency_presentation();', 'update terminal stop adapter if its production prefix changes'
adapter=exit_source+stop.split('{',1)[0]+'{'+retire.splitlines()[1]+'''
    assert!(success_message.is_none());
    STOP.store(code, Ordering::Relaxed);
    std::panic::panic_any(Stopped)
}
'''
constants='\n'.join(line for line in (ROOT/'src/power_button.rs').read_text().splitlines()
                    if line.startswith(('pub const SOURCE:', 'pub const REQUEST:')))
source=r'''
extern crate self as absd_kernel;
STOP_MODULE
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
mod framebuffer {
    use super::{AtomicBool,Ordering};
    pub static MANAGED:AtomicBool=AtomicBool::new(false);
    pub fn managed_drawing() -> bool { true }
    pub fn managed_terminal(managed:bool){MANAGED.store(managed,Ordering::Release)}
}
mod serial {
    use std::sync::atomic::{AtomicBool,Ordering};
    static MANAGED_PRESENTATION:AtomicBool=AtomicBool::new(false);
    pub fn set(managed:bool){MANAGED_PRESENTATION.store(managed,Ordering::Release)}
    pub fn managed()->bool{MANAGED_PRESENTATION.load(Ordering::Acquire)}
    #[derive(Clone, Copy)] enum Output { Diagnostic, User }
    fn display_byte_out(b:u8, _:Output){crate::UART.lock().unwrap().push(b)}
    pub fn quiet_notice(_: &str) {}
    // The paced screen queue is outside this routing check (B3; serial-tx
    // case button-fallback-screen covers it).
    fn abandon_screen_backlog(){}
    fn pacing_transition(){}
    STOP_REASON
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
// Run the actual forwarding function and the emergency presentation prefix.
// Replace the remaining stop/drain effects with a terminal marker.
STOP_ADAPTER
BUTTON_FUNCTION
fn main(){
    let case=std::env::args().nth(1).unwrap();
    let managed=!case.starts_with("headless");
    serial::set(managed);
    framebuffer::managed_terminal(managed);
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
    assert_eq!(framebuffer::MANAGED.load(Ordering::Acquire),managed&&!expired,"framebuffer presentation ownership");
    assert_eq!(serial::managed(),managed&&!expired,"ordinary managed ownership must survive");
    assert_eq!(STOP.load(Ordering::Relaxed),if expired{1}else{u32::MAX});
    assert_eq!(OFFERS.lock().unwrap().len(),if event{1}else{0});
    println!("PASS {case} retained={} uart={} stop={}",retained.len(),uart.len(),STOP.load(Ordering::Relaxed));
}
'''.replace('SERIAL_FUNCTIONS',functions).replace('STOP_MODULE',stop_module).replace('STOP_REASON',stop_reason).replace('STOP_ADAPTER',adapter).replace('BUTTON_FUNCTION',button).replace('CONSTANTS',constants)
(work/'routing.rs').write_text(source);binary=work/'routing'
subprocess.run(['rustc','+1.98.0','--edition=2024','-Awarnings',str(work/'routing.rs'),'-o',str(binary)],check=True)
rows=[]
for case in ('managed-timeout','headless-timeout','managed-event','headless-event','managed-idle','unarmed-timeout'):
    p=subprocess.run([str(binary),case],capture_output=True,text=True,timeout=5)
    rows.append(dict(case=case,rc=p.returncode,stdout=p.stdout,stderr=p.stderr,passed=p.returncode==0))
(work/'RESULTS.json').write_text(json.dumps(rows,indent=2)+'\n')
for row in rows:print(('PASS' if row['passed'] else 'FAIL'),row['case'])
assert all(row['passed'] for row in rows),rows

# Run the same terminal branch as a successful shell or served session.
# Substitute the device observations and intercept the final actuator.
main = ROOT / 'src/main.rs'
orderly = function(main, 'fn orderly_end(')
finish = function(main, 'fn finish_halt(')
halt = function(main, 'fn halt(') + function(main, 'fn terminal_halt(')
suite = function(ROOT/'src/suite.rs', 'fn end_boot(')
adapter = r'''
extern crate self as absd_kernel;
STOP_MODULE
static mut RESTART_ARMED: bool = false;
MANUAL_OFF_CONSTANT
fn case() -> String {std::env::args().nth(1).unwrap()}
pub fn serial_write(s:&str) {print!("{s}")}
mod serial {
    pub use crate::serial_write as write;
    pub use crate::serial_write as user_line;
    pub fn quiet_notice(message:&str){print!("screen: {message}");}
    pub fn record_only(write:impl FnOnce()){print!("serial-only: ");write();}
    pub fn emergency_presentation(){println!("visible")}
    pub fn flush_screen(){}
    pub fn hardware_notice(args:std::fmt::Arguments) {
        print!("screen: {args}");
        print!("serial: {args}");
    }
    pub fn enter_orderly(){}
    pub fn finish_output(){}
    pub fn tx_dropped()->u64{0}
    pub fn diagnostics_visible()->bool{false}
    use std::sync::atomic::{AtomicBool,Ordering};
    static INSTALLED_MENU:AtomicBool=AtomicBool::new(false);
    pub fn record(text:&str){text.bytes().for_each(|b|hidden().push(b))}
    STOP_REASON
    RESTART_ADVICE
}
mod framebuffer {
    pub fn fault_colors(){}
    pub fn notice(_: &str, _: u64){}
    pub fn fatal_text(bytes:&[u8]){print!("screen: {}",std::str::from_utf8(bytes).unwrap());}
}
mod smp_operator {pub fn retire(){crate::serial::record("later shutdown record\n");println!("retired")}}
mod nic_device {pub fn drain_at_exit(){println!("drain")}}
mod contain {
    pub fn exit(){println!("contain")}
    pub fn stops_allow_exit()->bool{!super::case().contains("lost")}
    pub fn stops_complete()->bool{stops_allow_exit() && !super::case().contains("e1000")}
}
mod storage_scan { pub fn stop_direct(){} }
mod xhci {pub fn exit_bare_keyboards(){} pub fn keyboard_quiet_at_exit()->bool{!super::case().contains("usb")}}
mod ahci_block {
    pub fn shutdown(){println!("ahci")}
    pub fn writes_complete()->bool{!super::case().contains("write")}
}
mod acpi_boot {pub fn poweroff_if_armed(){if super::case().ends_with("off"){println!("poweroff");std::process::exit(0)}}}
mod serial_tx {
    pub struct ExitPlan{pub report_first:Option<u32>,pub power_off:bool}
    pub fn exit_plan(code:u32,_:bool)->ExitPlan{ExitPlan{report_first:None,power_off:code==0}}
}
fn debug_exit(code:u32){println!("halt {code}");std::process::exit(0)}
fn attempt_reset(ok:bool)->!{assert!(ok);println!("reset");std::process::exit(0)}
fn main(){unsafe{RESTART_ARMED=case().contains("restart")};if case()=="fail-disk"{serial::record("BLOCK DEVICE FAILED: Device\n");exit_qemu(1)}if case().starts_with("direct-"){exit_qemu(0)}end_boot()}
'''
adapter = adapter.replace('MANUAL_OFF_CONSTANT', next(line for line in main.read_text().splitlines() if line.startswith('const MANUAL_OFF:')))
restart_constant = serial.read_text().split('pub(crate) const RESTART_AFTER_ERROR:', 1)[1].split(';', 1)[0]
adapter = adapter.replace('RESTART_ADVICE', 'const RESTART_AFTER_ERROR:' + restart_constant + ';\n'
                          + function(serial, 'pub(crate) fn fatal_restart_advice('))
adapter = adapter.replace('STOP_MODULE', stop_module).replace('STOP_REASON', stop_reason)
adapter += stop + 'fn poweroff_with_screen(inspection:bool){assert!(!inspection); acpi_boot::poweroff_if_armed()}\n'
adapter += 'fn display_exit_status(_:u32,_:Option<&str>){unreachable!()}\n'
adapter = adapter.replace('mod serial_tx {','mod serial_tx {'+function(ROOT/'src/serial_tx.rs','pub fn stopped_exit_code('))
offer = halt.index('    if restart_offer')
halt = halt[:offer] + '    assert!(!restart_offer);\n' + halt[halt.index('    loop {',offer):]
assert halt.count('asm!("cli", "hlt", options(nomem, nostack));') == 1
halt = halt.replace('asm!("cli", "hlt", options(nomem, nostack));', 'unreachable!("debug exit returned");')
advice = 'It is now safe to switch off the computer.'
restart_advice = 'screen: The system stopped after an error. Restart the computer.'
drivers = ['rtl8125_device','i219_device','e1000','virtio_blk_pci','nvme']
for driver in drivers:
    adapter += f'mod {driver} {{pub fn shutdown(){{println!("{driver}")}}}}\n'
(work/'end.rs').write_text(adapter + suite + retire + orderly + finish + exit_source + halt)
binary = work/'end'
subprocess.run(['rustc','+1.98.0','--edition=2024','-Aunused_unsafe',str(work/'end.rs'),'-o',str(binary)],check=True)
for case in ('manual','off','e1000-off','restart','usb','write','lost','restart-usb','restart-write','restart-lost'):
    lines = subprocess.check_output([binary,case],text=True,timeout=5).splitlines()
    events = ['visible','retired','drain','contain',*drivers[:-1],'ahci','nvme']
    assert [s for s in lines if s in events] == events, lines
    assert lines.index('nvme') < len(lines)-1
    if case in ('manual','off','e1000-off','restart'):
        assert restart_advice not in lines, lines
        assert lines[-1] == {'manual':'halt 0','off':'poweroff','e1000-off':'poweroff','restart':'reset'}[case], lines
        if case == 'e1000-off':
            end = lines.index('DEVICE END storage=drained input=quiesced network=drain-unconfirmed')
            assert lines[end + 1] == 'serial-only: Network shutdown could not be confirmed.', lines
            assert 'screen: Network shutdown could not be confirmed.' not in lines, lines
        if case != 'restart':
            end = next(i for i, line in enumerate(lines) if line.startswith('DEVICE END '))
            for channel in ('screen', 'serial'):
                progress = f'{channel}: Shutting down.'
                assert lines.count(progress) == 1 and lines.index(progress) < end, lines
                message = f'{channel}: {advice}'
                assert lines.count(message) == 1 and end < lines.index(message) < len(lines)-1, lines
        else:
            assert not any(advice in s for s in lines), lines
            assert lines[-2] == 'Restart requested.', lines
            assert any('network=stopped' in s for s in lines), lines
    else:
        assert lines[-1]=='halt 1' and any(s.startswith('SHUTDOWN INCOMPLETE') for s in lines), lines
        assert lines[-2] == restart_advice and lines.count(restart_advice) == 1, lines
        assert not any(advice in s or s.startswith(('reset', 'poweroff')) for s in lines), lines
    print('PASS end',case)

# A failed boot: the record before the stop, not a shutdown record, is drawn
# above the restart advice.
lines=subprocess.check_output([binary,'fail-disk'],text=True,timeout=5).replace('screen: ','').splitlines()
assert lines[-4:]==['ABSD could not use its disk.','Reason: BLOCK DEVICE FAILED: Device',
                    restart_advice.removeprefix('screen: '),'halt 1'],lines
print('PASS stop reason')

for case in ('direct-write-off','direct-usb-off','direct-lost-off'):
    lines=subprocess.check_output([binary,case],text=True,timeout=5).splitlines()
    assert 'poweroff' not in lines and not any(advice in s for s in lines), (case,lines)
    print('PASS no S5',case)

# Execute the production arming branch independently of PM1 I/O (covered
# by power_button.rs). S5 authorization is necessary for button I/O.
acpi = args.acpi_source.read_text()
start = acpi.index('\n    if button', acpi.index('let s5 = s5('))
end = acpi.index('\n    if reset', start)
arm = r'''
extern crate self as absd_kernel;
use std::sync::atomic::{AtomicBool,Ordering};
use std::fmt::Write;
struct Serial;
impl Write for Serial {fn write_str(&mut self,_:&str)->std::fmt::Result{Ok(())}}
fn write(_: &str){}
struct ButtonIo;
mod power_button {
    #[derive(Debug)] pub enum Error {ControlMethod, Other}
    pub struct Button;
    impl Button {pub fn arm(_: &(),_: &mut crate::ButtonIo)->Result<Self,Error>{Ok(Self)}}
}
static ARMED:AtomicBool=AtomicBool::new(false);
static BUTTON_ARMED:AtomicBool=AtomicBool::new(false);
static mut BUTTON:Option<power_button::Button>=None;
fn main(){
    let fadt=();
    for (button,off) in [(false,true),(true,false),(true,true)] {
        ARMED.store(off,Ordering::Release);
        BUTTON_ARMED.store(false,Ordering::Release);
        BRANCH
        assert_eq!(BUTTON_ARMED.load(Ordering::Acquire),button && off);
    }
}
'''
(work/'arm.rs').write_text(arm.replace('BRANCH',acpi[start:end]))
subprocess.run(['rustc','+1.98.0','--edition=2024','-Adead_code',str(work/'arm.rs'),'-o',str(work/'arm')],check=True)
subprocess.run([work/'arm'],check=True,timeout=5)
print('PASS fixed button requires both authorization and S5')

for case, final in [('e1000-off','poweroff'),('restart-e1000','reset'),
                    ('e1000-write-off','halt 1'),('e1000-lost-off','halt 1'),
                    ('restart-e1000-usb','halt 1')]:
    lines = subprocess.check_output([binary, case], text=True, timeout=5).splitlines()
    assert lines[-1] == final, (case, lines)
    if final == 'halt 1':
        assert not any(s.startswith('DEVICE END') for s in lines), lines
    else:
        assert any('network=drain-unconfirmed' in s for s in lines), lines
    if final == 'reset':
        assert lines[-2] == 'Restart requested.', lines
        assert 'serial-only: Network shutdown could not be confirmed.' in lines, lines
    assert not any('retirement complete' in s for s in lines), lines
    assert not any('network=quiesced' in s for s in lines), lines
    print('PASS fenced', case)
