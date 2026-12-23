#!/usr/bin/env python3
"""Replay actual suite expressions; missing private counters come from actual host consumers.

The fixture is a retained failed kernel-test summary, never a new guest verdict.
"""
from pathlib import Path
import argparse, hashlib, json, re, subprocess, sys, tempfile
ROOT = Path(__file__).resolve().parents[1]

def expression(source, name):
    source = re.sub(r'//[^\n]*', '', source)
    start = source.index('let ' + name + ' =')
    return source[start:source.index(';', start)+1]

def check_builder_refusals():
    source = (ROOT/'src/syscalls.rs').read_text()
    body = source[source.index('unsafe fn syscall_map'):source.index('unsafe fn syscall_unmap')]
    returns = list(re.finditer(r'return ERROR_NO_MEMORY;', body))
    assert returns, 'no map refusal paths found'
    for match in returns:
        prefix = body[max(0, match.start()-400):match.start()]
        assert 'builder_heap::refused' in prefix, 'map refusal bypasses builder telemetry: ' + prefix[-160:]
    print(f'BUILDER REFUSAL TELEMETRY OK paths={len(returns)}')

def section(source, begin, end):
    start = source.index(begin)
    return source[start:source.index(end, start)]


def check_block_request_accounting(work):
    """Compile the actual request path with device effects stubbed."""
    block = (ROOT / "src/block.rs").read_text()
    syscalls = (ROOT / "src/syscalls.rs").read_text()
    production = "\n".join((
        section(block, "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub enum BlockError", "pub enum DriverRefusal"),
        section(block, "pub fn read_limit(", "/// Once per boot:"),
        section(block, "/// Completion interrupts", "/// Let an ATA interrupt"),
        section(block, "pub fn read_transfer_sectors(", "pub fn sector_count_for("),
        section(block, "fn read_sectors_for_guarded(", "/// Reads consecutive sectors"),
        section(syscalls, "fn block_error(", "\n}\n") + "\n}\n",
    ))
    fixture = (ROOT / "scripts/fixtures/block-request-accounting.rs").read_text()
    source = work / "block-request-accounting.rs"
    binary = work / "block-request-accounting"
    source.write_text(production + fixture)
    subprocess.run(["rustc", "--edition=2024", "--test", "-Adead_code", source, "-o", binary], check=True)
    subprocess.run([binary], check=True)

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--work', type=Path)
    p.add_argument('--profile', type=Path, default=ROOT/'tests/fixtures/smoke-accounting-profile.json')
    p.add_argument('--serial', type=Path, default=ROOT/'tests/fixtures/smoke-accounting.txt')
    a = p.parse_args()
    if a.work is None:
        with tempfile.TemporaryDirectory(prefix='absd-smoke-accounting-') as d:
            subprocess.run([sys.executable, __file__, '--work', str(Path(d)/'proof'), '--serial', str(a.serial), '--profile', str(a.profile)], check=True)
        return
    a.work.mkdir(parents=True, exist_ok=False)
    check_block_request_accounting(a.work)
    consumers=subprocess.run([sys.executable, str(ROOT/'scripts/test-capacity-selftests.py'), '--work', str(a.work/'consumers')], capture_output=True, text=True)
    (a.work/'consumers.log').write_text(consumers.stdout+consumers.stderr)
    if consumers.returncode:
        print(consumers.stdout+consumers.stderr,end='');raise SystemExit(consumers.returncode)
    rows = json.loads((a.work/'consumers/RESULTS.json').read_text())
    observed = next(x['output'] for x in rows if x['case']=='object-accounting')
    cell, handle, pipe = map(int, re.search(r'cell=(\d+) handle=(\d+) pipe=(\d+)', observed).groups())
    child = next(x['output'] for x in rows if x['case']=='cell-accounting')
    child_cell = int(re.search(r'cell=(\d+)',child).group(1))
    profile=json.loads(a.profile.read_text())
    assert hashlib.sha256(a.serial.read_bytes()).hexdigest()==profile['serial_sha256'], 'serial/profile binding mismatch'
    assert re.fullmatch(r'[0-9a-f]{40}',profile['kernel_revision']), 'missing historical source identity'
    bounds=profile['capacities']
    assert set(bounds)=={'MAX_PROCESS_SLOTS','MAX_PROCESS_HANDLES','MAX_SPAWN_HANDLES','MAX_PIPES'}
    assert all(type(v) is int and v>0 for v in bounds.values())
    assert bounds['MAX_PROCESS_SLOTS']<=255 and bounds['MAX_PROCESS_HANDLES']<=256
    assert bounds['MAX_SPAWN_HANDLES']<=min(64,bounds['MAX_PROCESS_HANDLES']) and bounds['MAX_PIPES']<=65536
    data = a.serial.read_text()
    def value(key): return int(re.search(r'(?: |^)'+key+r'=(\d+)', data, re.M).group(1))
    values = {x:value(x) for x in ['spawns','reaps','exits','faults','kills','writes','maps','preempts','sleeps','timeouts']}
    for field,key in [('unknown_refusals','unknown'),('pointer_refusals','pointer'),('handle_refusals','handle'),('wait_refusals','wait'),('spawn_refusals','spawn'),('map_refusals','map'),('idle_entries','idle')]: values[field]=value(key)
    for left,right,key in [('transitions','stale_transitions','transitions'),('cell_waits','cell_wakeups','cell_waits'),('pipe_writes','pipe_reads','pipe_io'),('pipe_waits','pipe_wakeups','pipe_waits')]:
        values[left],values[right]=map(int,re.search(key+r'=(\d+)/(\d+)',data).groups())
    values['cell_refusals']=cell+child_cell; values['pipe_refusals']=pipe
    source=(ROOT/'src/suite.rs').read_text()
    check_builder_refusals()
    stats_source=(ROOT/'src/sched.rs').read_text()
    for field in values:
        assert re.search(r'pub '+field+r': u64,',stats_source), 'actual RuntimeStats field type changed: '+field
    declarations='\n'.join(f'{k}: u64,' for k in values)+'\ninit_status: Option<i32>,'
    entries=','.join(f'{k}:{v}' for k,v in values.items())+f',init_status:Some({value("init")})'
    # Helper extraction includes only functions actually used by these predicates.
    helpers=''
    if 'fn smoke_handle_refusals(' in source:
        start=source.index('fn smoke_handle_refusals('); end=source.index('\n/// Evaluates',start)
        helpers=source[start:end]
    abi=ROOT/'abi/src/syscall.rs'; obj=ROOT/'src/object.rs'
    minimum=re.search(r'const MIN_STRESS_SPAWNS: u64 = \d+;',source).group()
    constants='\n'.join(re.search(r'pub const '+n+r': usize = \d+;', f.read_text()).group() for n,f in [('MAX_PROCESS_HANDLES',abi),('MAX_PROCESS_SLOTS',abi),('MAX_SPAWN_HANDLES',abi),('MAX_PIPES',obj)])
    current_constants=constants
    current_bounds={name:int(value) for name,value in re.findall(r'pub const (MAX_[A-Z_]+): usize = ([0-9]+);',constants)}
    constants='\n'.join(f'pub const {name}: usize = {value};' for name,value in bounds.items())
    code=constants+'\nextern crate self as absd_kernel; mod syscall {pub use crate::{MAX_PROCESS_SLOTS,MAX_SPAWN_HANDLES,MAX_PROCESS_HANDLES};} mod object {pub use crate::MAX_PIPES;}\nmod smp_user {pub fn pressure_reservation()->u64{0}}\n'+minimum+'\n'+helpers+'\n#[derive(Clone)]struct Stats{'+declarations+'}\nfn predicates(stats:&Stats)->(bool,bool){'+expression(source,'lifecycle')+expression(source,'abi')+'(lifecycle,abi)}\nfn main(){let base=Stats{'+entries+'};println!("replayed lifecycle/ABI={:?}; non-emitted cell/pipe from actual table/syscall consumers",predicates(&base));assert_eq!(predicates(&base),(true,true));\n'
    for field in ['handle_refusals','unknown_refusals','pointer_refusals','wait_refusals','spawn_refusals','map_refusals','cell_refusals','pipe_refusals','timeouts']:
        code+='for delta in [-1isize,1] {let mut bad=base.clone(); if delta<0 && bad.'+field+'==0 {continue;} bad.'+field+'=(bad.'+field+' as isize+delta)as u64; assert_ne!(predicates(&bad),(true,true),"counter '+field+' mutation accepted");}\n'
    code+='let mut bad=base.clone();bad.init_status=Some(1);assert!(!predicates(&bad).0);let mut bad=base.clone();bad.reaps-=1;assert!(!predicates(&bad).0);println!("17 exact-counter neighbors and init/reap negative controls rejected");}\n'
    (a.work/'proof.rs').write_text(code)
    # The replayed helpers are the test-init suite's (#188 slice 0).
    subprocess.run(['rustc','+1.95.0','--edition=2024','--cfg','feature="test-init"',str(a.work/'proof.rs'),'-o',str(a.work/'proof')],check=True)
    result=subprocess.run([str(a.work/'proof')],capture_output=True,text=True)
    (a.work/'result.log').write_text(result.stdout+result.stderr)
    files=['tests/fixtures/smoke-accounting-profile.json','src/sched.rs','src/suite.rs','abi/src/syscall.rs','src/object.rs','scripts/test-smoke-accounting.py','tests/fixtures/smoke-accounting.txt']
    sources={x:hashlib.sha256((ROOT/x).read_bytes()).hexdigest() for x in files}
    sources.update({str(p.resolve()):hashlib.sha256(p.read_bytes()).hexdigest() for p in [a.serial,a.profile]})
    (a.work/'SOURCE.json').write_text(json.dumps(sources,indent=2)+'\n')
    print(result.stdout+result.stderr,end='')
    if result.returncode:raise SystemExit(result.returncode)
    # The old serial record must never become a passing current-profile run.
    # Compile the same actual predicates under today's capacities as a negative.
    if current_bounds!=bounds:
        current=code.replace(constants,current_constants,1)
        current=current[:current.index('fn main(){')]+"fn main(){let base=Stats{"+entries+"}; assert_ne!(predicates(&base),(true,true),\"historical record accepted under current capacities\");}\n"
        (a.work/'current-profile.rs').write_text(current)
        subprocess.run(['rustc','+1.95.0','--edition=2024','--crate-name=current_profile','--cfg','feature="test-init"',str(a.work/'current-profile.rs'),'-o',str(a.work/'current-profile')],check=True)
        subprocess.run([str(a.work/'current-profile')],check=True)
        print('historical serial refuses under current profile; no new guest verdict')
if __name__=='__main__': main()
