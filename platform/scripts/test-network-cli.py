#!/usr/bin/env python3
"""Actual network CLI mains and CRT on a host kernel shim."""
import argparse, hashlib, json, os
from pathlib import Path
import re, subprocess
ROOT=Path(__file__).resolve().parents[1]
def verified_utils(destination):
    destination.mkdir()
    result=subprocess.check_output(['/bin/sh','-ec','. "$1"; found=$(absd_snapshot "$2" "$3"); test "$found" = "$ABSD_UTILS_TREE"; printf "%s\\n%s\\n" "$ABSD_UTILS_COMMIT" "$ABSD_UTILS_TREE"','sh',str(ROOT/'scripts/inputs.sh'),str(ROOT/'target/absd-utils-source'),str(destination)],text=True).splitlines()
    return {'ABSD_UTILS_COMMIT':result[0],'ABSD_UTILS_TREE':result[1],'utils_snapshot_verified':True}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--target-dir',type=Path,required=True)
    args=parser.parse_args();work=args.work.resolve();work.mkdir(parents=True,exist_ok=False)
    target=args.target_dir.resolve();target.mkdir(parents=True,exist_ok=False)
    utils=verified_utils(target/'utils')
    (work/'src').mkdir()
    runtime=(ROOT/'runtime/src/lib.rs').read_text();start=runtime.index('    // A client of a file server asks');end=runtime.index('    #[cfg(not(feature = "c-entry"))]',start)
    (work/'src/crt.rs').write_text('fn actual_crt(name:&[u8]) {\n'+runtime[start:end]+'}\n')
    common=(ROOT/'tests/fixtures/logs_startup.rs').read_text().split('\nfn main() {',1)[0].replace('mod health;\nmod logs;\n','')
    (work/'src/owe.rs').write_text((ROOT/'src/bin/owe.rs').read_text().replace('#![cfg_attr(target_os = "absd", feature(restricted_std))]\n',''))
    common=common.replace('@OWE@',json.dumps(str(work/'src/owe.rs'))).replace('@LOGD_REQUEST@',json.dumps(str(ROOT/'src/logd_request.rs')))
    common=common.replace('let mut server = Server::new(fs, 6, Vec::new());','seed_network(&mut fs);\n        let mut server = Server::new(fs, 6, Vec::new());')
    # The logger role intentionally refuses ordinary diagnostic paths. This
    # isolated reader uses the real control channel with a read-only /var/log
    # mount, not the logger's journal-specific authority.
    common=common.replace('Server::new(fs, 6, Vec::new())', 'Server::new(fs, 6, vec![absd_fsd::proto::Mount::new(b"/var/log", false)])')
    common=common.replace('assert!(server.attach_logger(6));', '')
    common=common.replace('self.server.dispatch(\n                    6,', 'self.server.dispatch(\n                    0,')
    common=common.replace('now: 0,','now: if std::env::var("SAMPLE_MODE").as_deref()==Ok("stale"){absd_fsd::net_status::MAX_AGE_TICKS+100}else{100},')
    common=common.replace('if self.mode == "silent" ||','if std::env::var("FAULT_OP").ok().and_then(|s|s.parse::<u8>().ok())==Some(operation) || self.mode == "silent" ||')
    common=common.replace('fn report() {','fn report() {\n    eprintln!("FIXTURE queries={:?}", observation::queries());')
    modules=''.join('#[allow(dead_code)] #[path='+json.dumps(str(ROOT/path))+'] '+vis+'mod '+name+';\n' for name,path,vis in [('fsd_escrow','runtime/src/fsd_escrow.rs','pub '),('fsd','runtime/src/fsd.rs','pub '),('wire_kind','runtime/src/wire_kind.rs',''),('wire','runtime/src/kernel_log_wire.rs','')])
    for name in ['ifconfig','netstat']:
        source=(ROOT/f'src/bin/{name}.rs').read_text().replace('#![cfg_attr(target_os = "absd", feature(restricted_std))]\n','')
        source=source.replace('#[path = "../network_native.rs"]','#[path = '+json.dumps(str(ROOT/'src/network_native.rs'))+']').replace('std::process::exit(','crate::__absd_std_exit(')
        (work/f'src/{name}_main.rs').write_text(source+'\npub fn invoke(){ main(); }\n')
    # Host std opens host files. Redirect only this CLI's fixed directory, so
    # its real bounded reader consumes the same encoded bytes as the FSD shim.
    network_log = work/'network-log'
    network_log.mkdir()
    source = (ROOT/'src/bin/net_status.rs').read_text().removeprefix('#![feature(restricted_std)]\n')
    source = source.replace('#[path = "../net_summary.rs"]', '#[path = '+json.dumps(str(ROOT/"src/net_summary.rs"))+']')
    source = source.replace('#[path = "../net_status_read.rs"]',
                            '#[path = '+json.dumps(str(ROOT/'src/net_status_read.rs'))+']')
    source = source.replace('Path::new("/var/log")', 'Path::new('+json.dumps(str(network_log))+')')
    (work/'src/net_status_main.rs').write_text(
        source.replace('std::process::exit(', 'crate::__absd_std_exit(')+'\npub fn invoke(){ main(); }\n')
    (work/'src/main.rs').write_text(modules+common+'\n'+(ROOT/'tests/fixtures/network_cli.rs').read_text())
    deps=''.join(name+'={path='+json.dumps(str(ROOT/path))+'}\n' for name,path in [('absd-fsd','fsd'),('absd-fs','fs'),('absd-broker','broker'),('absd-release','release'),('absd-utils',target/'utils')])
    (work/'Cargo.toml').write_text('[package]\nname="network-cli-proof"\nversion="0.1.0"\nedition="2024"\n[workspace]\n[dependencies]\n'+deps+'serde_json="1.0"\n[profile.dev]\ndebug=0\nincremental=false\n')
    paths=['runtime/src/lib.rs','runtime/src/fsd.rs','runtime/src/fsd_escrow.rs','runtime/src/wire_kind.rs','runtime/src/kernel_log_wire.rs','tests/fixtures/logs_startup.rs','tests/fixtures/network_cli.rs','scripts/test-network-cli.py','src/bin/owe.rs','src/bin/ifconfig.rs','src/bin/netstat.rs','src/bin/net_status.rs','src/network_native.rs','src/network_inspect.rs','src/network_address.rs','src/net_status_read.rs','src/net_summary.rs','fsd/src/net_status.rs','fsd/src/recovery.rs','fsd/src/server.rs']
    (work/'SOURCE.json').write_text(json.dumps({'scope':__doc__,'revision':subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(),'sources':{p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest()for p in paths},**utils},indent=2)+'\n')
    env=dict(os.environ,CARGO_TARGET_DIR=str(args.target_dir.resolve()),CARGO_BUILD_JOBS=os.environ.get('CARGO_BUILD_JOBS','2'),CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0')
    subprocess.run(['cargo','+1.95.0','build','--manifest-path',str(work/'Cargo.toml'),'--target','x86_64-unknown-linux-gnu','--offline'],env=env,check=True)
    binary=args.target_dir.resolve()/'x86_64-unknown-linux-gnu/debug/network-cli-proof'
    cases=[]
    for tool in ['ifconfig','netstat']:
        for argv,status in [(['--help'],0),(['selected','up'],2),(['-r'],2)]:cases.append((tool,argv,'wrong',{},status,[],[],None))
    for argv in [[], ['-n']]: cases.append(('netstat',argv,'wrong',{},0,[256],[],'RX-frames'))
    for mode in ['current','missing','silent','wrong']:
        cases.append(('netstat',['-i'],mode,{},0,[256],[],'RX-frames'))
    for argv in [['-in'],['-ni'],['-i','-n'],['-n','-i']]:cases.append(('netstat',argv,'wrong',{},0,[256],[],'RX-frames'))
    for mode,needle,ops in [('current','retained inet=10.0.2.15/24',None),('missing','fsd_absent',[]),('silent','no_answer',[23]),('wrong','FSD PROTOCOL REFUSED',[23])]:cases.append(('ifconfig',[],mode,{},0,[256,512,513],ops,needle))
    for sample,needle in [('effective','IPv4 routes at sample: connected=10.0.2.0/24 default=10.0.2.2'),
                          ('unknown','retained effective inet=unknown routes=unknown')]:
        cases.append(('ifconfig',[],'current',{'SAMPLE_MODE':sample},0,[256,512,513],None,needle))
    for sample,needle in [('wrongboot','wrong_boot'),('stale','stale')]:cases.append(('ifconfig',['-a'],'current',{'SAMPLE_MODE':sample},0,[256,512,513],None,needle))
    for tool,argv in [('ifconfig',[]),('netstat',['-i'])]:
        cases.append((tool,argv,'current',{'NIC_MODE':'absent'},0,[256,512]if tool=='ifconfig'else[256],None,'no initialized interface'))
        cases.append((tool,argv,'current',{'NIC_MODE':'disabled'},0,[256,512,513]if tool=='ifconfig'else[256],None,'unknown'))
        for nic in ['ap','error']:cases.append((tool,argv,'wrong',{'NIC_MODE':nic},1,[256],[],'unavailable'if nic=='error'else'unsupported'))
    for op in ['2','3']:cases.append(('ifconfig',[],'current',{'FAULT_OP':op},0,[256,512,513],None,'unavailable'))
    for sample, status, needle in [
        ('bound-no-listener', 0, 'listener: inactive (see svc status sshd)'),
        ('bound', 0, 'renews in 3 min 20 s'),
        ('bound-host-route', 0, 'IPv4 routes at sample: connected=10.0.2.15/32 default=192.0.2.1'),
        ('renewal-due', 0, 'renewal due at sampled deadline'),
        ('deadline-passed', 0, 'sampled lease deadline passed'),
        ('renewing', 0, 'DHCPv4 at sample: renewing'),
        ('expired', 1, 'DHCPv4 at sample: expired, retrying'),
        ('short', 1, 'lease too short to use: 59 s'),
        ('requested', 0, 'requested: 10.0.2.15/24 gateway=10.0.2.2 (installed state unknown)'),
        ('effective', 0, 'IPv4 routes at sample: connected=10.0.2.0/24 default=10.0.2.2'),
        ('no-gateway', 0, 'IPv4 routes at sample: connected=10.0.2.0/24 default=none'),
        ('unknown', 1, 'effective at sample: address=unknown routes=unknown'),
        ('unknown-carrier', 1, 'device: carrier=unknown disabled=unknown'),
        ('wrongboot', 1, 'unavailable (wrong_boot)'),
    ]:
        cases.append(('net-status',[],'current',{'SAMPLE_MODE':sample},status,[],[23,23],needle))
    cases.extend([
        ('net-status', [], 'current', {'SAMPLE_MODE':'effective', 'TTY_SAMPLE':'1'}, 0, [], [23,23], 'IPv4: 10.0.2.15/24'),
        ('net-status', ['-v'], 'current', {'SAMPLE_MODE':'effective', 'TTY_SAMPLE':'1'}, 0, [], [23,23], 'IPv4 routes at sample:'),
        ('net-status', ['--json'], 'current', {'SAMPLE_MODE':'effective'}, 0, [], [23,23], None),
        ('net-status', ['--report'], 'current', {'SAMPLE_MODE':'bound-no-listener'}, 0, [], [23,23], 'Listener: inactive'),
    ])
    failed=[]
    for n,(tool,argv,mode,extra,status,queries,ops,needle)in enumerate(cases):
        run=subprocess.run([str(binary),*argv],env=dict(env,EXEC_NAME='/bin/'+tool,SERVER_MODE=mode,NET_STATUS_FIXTURE_DIR=str(network_log),**extra),capture_output=True,text=True,timeout=15)
        text=run.stdout+run.stderr;(work/f'case-{n:02}.log').write_text(text)
        def found(label):
            m=re.search(r'FIXTURE '+label+r'=(\[[\d, ]*\])',text);return json.loads(m.group(1))if m else None
        q=found('queries');o=found('operations');tick=re.search(r'FIXTURE operations=.* ticks=(\d+)',text);checks=[run.returncode==status,q==queries,ops is None or o==ops,needle is None or needle in text]
        if tool == 'net-status' and extra['SAMPLE_MODE'] in {'requested', 'unknown', 'expired', 'short'}:
            checks.append('IPv4 routes at sample:' not in run.stdout)
        if tool == 'net-status':
            sample = extra['SAMPLE_MODE']
            if argv == ['--json']:
                checks.append(json.loads(run.stdout)['address']=='10.0.2.15/24')
            checks.append('ms since boot' not in run.stdout)
            if sample == 'renewing':
                checks.append('lease expires in 2 min 0 s (unless renewed)' in run.stdout)
            if argv == ['--report']:
                checks.extend(['help ssh' in run.stdout, '10.0.2.' not in run.stdout, 'port 22' not in run.stdout])
            elif sample == 'bound-no-listener':
                checks.append('DHCPv4 at sample: bound' in run.stdout and 'listener: listening' not in run.stdout)
            if sample == 'short':
                checks.append('listener: waiting for lease' in run.stdout)
        if tool=='ifconfig' and status==0 and queries:
            checks.append(re.search(r'selected:.*retained (effective )?inet=',run.stdout,re.S) is not None)
            if mode=='silent':checks.append(tick is not None and int(tick.group(1))<=1100)
            if extra.get('SAMPLE_MODE'):checks.append('retained inet=10.0.2.15'not in run.stdout)
            if mode=='current'and not extra:checks.extend(['source=/var/log/network-status' in run.stdout,'age=40 ticks'in run.stdout,'installed state unknown' in run.stdout])
        if extra.get('NIC_MODE')=='absent':checks.extend(['ether=unknown'in run.stdout,'driver=e1000'not in run.stdout,'rx frames=0'not in run.stdout])
        if extra.get('NIC_MODE')=='disabled'and tool=='ifconfig':checks.extend(['carrier=unknown'in run.stdout,'rx frames=12'in run.stdout])
        if extra.get('FAULT_OP'):
            fault=int(extra['FAULT_OP']);expected=[23,1,3,2] if fault==2 else [23,1,3];checks.extend([o==expected,tick is not None and int(tick.group(1))==1100])
        ok=all(checks);print(f'case={n} tool={tool} argv={argv} server={mode} extra={extra} status={run.returncode} queries={q} ops={o} {"PASS"if ok else"FAIL"}',flush=True)
        if not ok:failed.append(n)
    if failed:raise SystemExit('failed actual CLI cases: '+str(failed))
    print(f'PASS {len(cases)} actual network CLI controls')
if __name__=='__main__':main()
