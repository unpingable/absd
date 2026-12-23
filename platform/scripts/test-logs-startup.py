#!/usr/bin/env python3
"""Execute actual CRT, logs/health dispatch and FSD client/decoder on a host transport."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--target-dir', type=Path, required=True)
    parser.add_argument('--mutants', action='store_true', help='also require each logd settle mutant to fail its case')
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    (work/'src').mkdir()
    source = (ROOT/'runtime/src/lib.rs').read_text()
    start = source.index('    // A client of a file server asks')
    end = source.index('    #[cfg(not(feature = "c-entry"))]', start)
    # Private transport selection uses the marker consumed from startup words.
    private_start=source.index('    let fsd_client_marker =')
    private_end=source.index('    let mut argv:',private_start)
    (work/'src/crt.rs').write_text('fn actual_crt(name: &[u8]) {\n'+source[start:end]+'}\nfn actual_private_client(named:bool,name:&[u8],words:&mut Vec<Vec<u8>>){\n'+source[private_start:private_end]+'}\n')
    logs = (ROOT/'src/bin/logs.rs').read_text().replace('#![cfg_attr(target_os = "absd", feature(restricted_std))]\n', '')
    logs = logs.replace('target_os = "absd"', 'feature = "absd-host-fixture"')
    logs = logs.replace('    fs::File,', '').replace('std::process::exit(', 'crate::__absd_std_exit(')
    logs += '\npub fn invoke() { main(); }\n'
    (work/'src/logs.rs').write_text('use crate::FileAdapter as File;\n'+logs.replace('//!', '//', 1))
    owe = (ROOT/'src/bin/owe.rs').read_text().replace('#![cfg_attr(target_os = "absd", feature(restricted_std))]\n', '')
    # The host fixture substitutes journal transport. The item syscall has
    # a separate native fixture and must stay behind its native target guard.
    owe = '\n'.join(line if '// Native item transport.' in line
                    else line.replace('target_os = "absd"', 'feature = "absd-host-fixture"')
                    for line in owe.split('\n'))
    owe = owe.replace('std::process::exit(', 'crate::__absd_std_exit(')
    (work/'src/owe.rs').write_text(owe+'\npub fn invoke() { main(); }\n')
    health = (ROOT/'src/bin/health.rs').read_text().replace('#![feature(restricted_std)]\n', '')
    health = health.replace('#[path = "../health_observation.rs"]', '#[path = '+json.dumps(str(ROOT/'src/health_observation.rs'))+']')
    health = health.replace('std::process::exit(', 'crate::__absd_std_exit(').replace('std::fs::read(', 'crate::fixture_read(').replace('std::fs::metadata(', 'crate::fixture_metadata(')
    (work/'src/health.rs').write_text(health+'\npub fn invoke() { main(); }\n')
    def compose(sources):
        fixture = (ROOT/'tests/fixtures/logs_startup.rs').read_text().replace('@OWE@', json.dumps(str(work/'src/owe.rs'))).replace('@LOGD_REQUEST@', json.dumps(str(sources.get('src/logd_request.rs', ROOT/'src/logd_request.rs'))))
        modules = ''.join('#[allow(dead_code)] #[path='+json.dumps(str(sources.get(path, ROOT/path)))+'] '+visibility+'mod '+name+';\n' for name, path, visibility in [('fsd_escrow','runtime/src/fsd_escrow.rs','pub '),('fsd','runtime/src/fsd.rs','pub '),('wire_kind','runtime/src/wire_kind.rs',''),('wire','runtime/src/kernel_log_wire.rs','')])
        (work/'src/main.rs').write_text(modules+fixture)
    compose({})
    deps = ''.join(name+'={path='+json.dumps(str(ROOT/path))+'}\n' for name, path in [('absd-fsd','fsd'),('absd-fs','fs'),('absd-broker','broker'),('absd-release','release'),('absd-utils','target/absd-utils-source')])
    (work/'Cargo.toml').write_text('[package]\nname="logs-startup-proof"\nversion="0.1.0"\nedition="2024"\n[workspace]\n[features]\nabsd-host-fixture=[]\n[dependencies]\n'+deps+'serde_json="1.0"\n[profile.dev]\ndebug=0\n')
    binding = {'scope':'actual CRT selection/full runtime FSD/logs/owe parser-dispatch/health main and real FSD server; only syscall, kernel-read and host File transport adapter substituted; NIC executable-name cases use the existing logs volatile body and test CRT policy only, not NIC CLI main; no guest claim', 'revision':subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(), 'source_sha256':{str(ROOT/p):hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in ['runtime/src/lib.rs','runtime/src/fsd.rs','runtime/src/fsd_escrow.rs','runtime/src/wire_kind.rs','runtime/src/kernel_log_wire.rs','src/bin/logs.rs','src/bin/owe.rs','src/bin/health.rs','src/health_observation.rs','src/logd_request.rs','fsd/src/journal_rpc.rs','fsd/src/exact_exchange.rs','fsd/src/delimit.rs','fsd/src/client_startup.rs','fsd/src/version.rs','fsd/src/server.rs','tests/fixtures/logs_startup.rs','scripts/test-logs-startup.py']}}
    (work/'SOURCE.json').write_text(json.dumps(binding,indent=2)+'\n')
    env = dict(os.environ, CARGO_TARGET_DIR=str(args.target_dir.resolve()), CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0', CARGO_PROFILE_DEV_DEBUG='0')
    subprocess.run(['cargo','+1.95.0','build','--manifest-path',str(work/'Cargo.toml'),'--features','absd-host-fixture','--target','x86_64-unknown-linux-gnu','--offline'],env=env,check=True)
    binary = args.target_dir.resolve()/'x86_64-unknown-linux-gnu/debug/logs-startup-proof'
    cases = []
    for mode in ['missing','silent','wrong','malformed','refused','current']:
        cases.append((mode, ['--volatile'], {}, 0, 'Logging is retrying.', []))
        cases.append((mode, ['--health'], {}, 0, 'unknown', [] if mode=='missing' else [23] if mode!='current' else None))
    cases += [('silent',['--volatile'],{'EXEC_NAME':'logs'},0,'Logging is retrying.',[]),('silent',['--health'],{'EXEC_NAME':'/usr/bin/logs'},0,'unknown',[23]),('wrong',[],{},104,'FSD PROTOCOL REFUSED',[23]),('silent',[],{},104,'no_answer',[23]),('current',[],{},0,'fixture retained record',None),('wrong',[],{'ACTION':'spoof'},104,'FSD PROTOCOL REFUSED',[23]),('wrong',[],{'ACTION':'raw'},104,'FSD PROTOCOL REFUSED',[23]),('wrong',[],{'ACTION':'raw_bounded'},104,'FSD PROTOCOL REFUSED',[23]),('current',[],{'ACTION':'raw_version'},104,'FSD PROTOCOL REFUSED',[23,23]),('current',[],{'ACTION':'failed_recheck'},104,'FSD PROTOCOL REFUSED',[23,23,23]),('silent',[],{'ACTION':'late_reply'},104,'FSD PROTOCOL REFUSED',[23]),('current',[],{'ACTION':'rebind'},104,'FSD PROTOCOL REFUSED',[23,1,2,23]),('silent',[],{'EXEC_NAME':'logd'},75,'no_answer',[23]),('silent',[],{'EXEC_NAME':'ordinary'},104,'no_answer',[23]),('current',['--health'],{'READ_ERROR':'1'},1,'Permission denied',None),('current',['--volatile'],{'RING_ERROR':'1'},1,'kernel-view',[])]
    # Combined acquisition and selector contract: refusal never becomes empty
    # history, and a valid sample comes from the actual Journal producer.
    for mode in ['missing', 'silent', 'wrong', 'malformed', 'refused']:
        cases.append((mode, ['--health', '-b', '0'], {}, 1, 'collector-health unavailable for explicit boot selection', [] if mode=='missing' else [23]))
    cases += [('current',['--health','-b','0'],{},0,'sample_boot=0123456789abcdef0123456789abcdef',None),('current',['--health','-b','-1'],{},1,'no previous boot retained',None),('current',['--health','-b','ffffffffffffffffffffffffffffffff'],{},1,'requested boot is not retained',None),('current',['--health','-b','0'],{'READ_ERROR':'1'},1,'Permission denied',None)]
    cases += [('current',[],{'EXEC_NAME':'/bin/health','ACTION':'health_refused'},1,'release: FSD PROTOCOL REFUSED',None),('current',[],{'EXEC_NAME':'/bin/health','ACTION':'health_timeout'},1,'release: FSD PROTOCOL REFUSED reason=no_answer',None)]
    # These execute the real CRT with NIC-tool executable names, then the
    # existing logs --volatile kernel-only body. They prove startup timing
    # only, not ifconfig/netstat CLI parsing or their observation bodies.
    for name in ['/bin/ifconfig', '/bin/netstat']:
        for mode in ['missing', 'silent', 'wrong']:
            cases.append((mode, ['--volatile'], {'EXEC_NAME': name}, 0,
                          'Logging is retrying.', []))
        for action in ['raw', 'raw_bounded']:
            cases.append(('wrong', [], {'EXEC_NAME': name, 'ACTION': action},
                          104, 'FSD PROTOCOL REFUSED', [23]))
    # owe defers pre-main admission so its own absolute deadline controls every
    # provider failure; help needs no filesystem exchange at all.
    cases.append(('silent', ['logd'], {'EXEC_NAME': '/bin/owe'}, 2, 'State: UNKNOWN', [23]))
    cases.append(('wrong', ['logd'], {'EXEC_NAME': '/bin/owe'}, 2, 'State: UNKNOWN', [23]))
    cases.append(('missing', ['logd'], {'EXEC_NAME': '/bin/owe'}, 2, 'State: UNKNOWN', []))
    cases.append(('silent', ['--help'], {'EXEC_NAME': '/bin/owe'}, 0, 'usage: owe logd', []))
    # Near names receive ordinary pre-main admission, even when the selected
    # body would otherwise use no filesystem. Matching is by full basename.
    for name in ['/bin/ifconfig-extra', '/bin/netstat-extra',
                 '/bin/ifconfigx', '/bin/netstatx']:
        cases.append(('silent', ['--volatile'], {'EXEC_NAME': name},
                      104, 'no_answer', [23]))
    cases.append(('current',[],{'EXEC_NAME':'ordinary','ACTION':'private_partial','PRIVATE_STARTUP':'1'},0,'PRIVATE exact ordinary runtime read continuation PASS',[23,1,3,2]))
    cases += [('current',[],{'EXEC_NAME':'ordinary','ACTION':'private_partial','ACCOUNT_MODE':'accounted'},0,'PRIVATE exact ordinary runtime read continuation PASS',[23,1,3,2]),('current',[],{'EXEC_NAME':'ordinary','ACTION':'private_partial','PRIVATE_STARTUP':'1'},0,'PRIVATE exact ordinary runtime read continuation PASS',[23,1,3,2]),('current',[],{'EXEC_NAME':'ordinary','ACCOUNT_MODE':'closing'},104,'FSD CLIENT private channel refused code=-116',[])]
    cases.append(('current',[],{'EXEC_NAME':'ordinary','ACTION':'private_publish','PRIVATE_STARTUP':'1'},0,'PRIVATE actual reserve codec and COMMIT_R consumer PASS',[23,36,36,36]))
    for loss in ['server_gone','reply_eof','issuer_closed','silence']:
        cases.append(('current',[],{'EXEC_NAME':'ordinary','ACTION':'private_partial','PRIVATE_STARTUP':'1','PRIVATE_LOSS':loss},0,'PRIVATE missing remainder '+loss,None))
    cases.append(('current',[],{'EXEC_NAME':'ordinary','ACTION':'private_late_activation'},0,'PRIVATE late transport activation refused PASS',[23]))
    # logd's settle through the actual runtime transport, private and legacy
    # (unaccounted served boots): a late OPEN settles and later operations
    # follow; a late reply carrying another sequence word, or none at all,
    # ends the generation (exit 75 path).
    for kind, extra in [('PRIVATE', {'PRIVATE_STARTUP': '1'}), ('LEGACY', {})]:
        for case, expect in [('late', 'logd late reply settled waited=300 later operations PASS'),
                             ('late_wrong', 'logd late wrong-sequence reply refused reattach PASS'),
                             ('stalled', 'logd stalled server reattach after 1000 ticks PASS')]:
            cases.append(('current',[],{'EXEC_NAME':'ordinary','ACTION':'private_settle','SETTLE_CASE':case,**extra},0,kind+' '+expect,None))
    # #210: both button and SSH boots start this same logger/SSH pair.
    # Delay the FSD reply across real pre-main admission, not a mock check.
    # The 6001-tick case also exceeds init's unchanged logger watchdog.
    for private in ({}, {'PRIVATE_STARTUP': '1'}):
        for delay in (1500, 6001):
            for name in ('logd', '/bin/sshd'):
                cases.append(('current', [], {'EXEC_NAME': name, 'ACTION': 'slow_first_boot',
                    'HOST_KEY_DELAY_TICKS': str(delay), **private}, 0,
                    f'SLOW FIRST BOOT startup ready without refusal name={name} waited={delay}', None))
    for private in ({}, {'PRIVATE_STARTUP': '1'}):
        cases.append(('current', [], {'EXEC_NAME': 'logd', 'ACTION': 'slow_first_boot',
            'HOST_KEY_DELAY_TICKS': '60001', **private}, 75, 'no_answer', [23]))
        cases.append(('wrong', [], {'EXEC_NAME': 'logd', 'HOST_KEY_DELAY_TICKS': '1500',
            **private}, 104, 'FSD PROTOCOL REFUSED', [23]))
    failures = []
    for n,(mode,argv,extra,status,contains,ops) in enumerate(cases):
        run = subprocess.run([str(binary),*argv],env=dict(env,SERVER_MODE=mode,**extra),capture_output=True,text=True,timeout=15)
        combined = run.stdout+run.stderr
        (work/f'case-{n:02}.log').write_text(combined)
        actual = re.search(r'FIXTURE operations=(\[[\d, ]*\]) ticks=(\d+)', combined)
        found = json.loads(actual.group(1)) if actual else None
        checks = [run.returncode==status, contains in combined, ops is None or found==ops]
        if argv == ['--health'] and mode!='current':
            checks += ['Current collector persistence, errors, and consecutive-unproductive count are unknown.' in run.stdout,'Retained sample unavailable: FSD PROTOCOL REFUSED' in run.stdout,'observed_state=retrying' in run.stdout,'No retained collector sample is available.' not in run.stdout]
        if '--health' in argv and '-b' in argv:
            if mode!='current':
                checks += ['Last retained collector sample' not in run.stdout, 'No retained collector sample is available.' not in run.stdout, 'kernel-view' not in combined]
            elif not extra and argv[-1]=='0':
                checks += [found is not None and found[:2]==[23,1] and found.count(23)==1, 'Supervisor observation unavailable for the selected boot' in run.stdout, 'observed_boot=' not in run.stdout]
        if mode=='silent' and '--health' in argv:
            checks += [actual is not None and int(actual.group(2))<=1000]
        if mode=='silent' and extra.get('EXEC_NAME')=='logd':
            checks += [actual is not None and int(actual.group(2))==60000]
        if mode=='silent' and extra.get('EXEC_NAME')=='/bin/owe' and argv==['logd']:
            checks += [actual is not None and int(actual.group(2))<=1000]
        if mode=='current' and not extra and argv in [[], ['--health']]:
            checks += [found is not None and found[:2]==[23,1] and found.count(23)==1]
        if extra.get('ACTION', '').startswith('health_'):
            checks += [all(label in run.stdout for label in ['boot:', 'recovery:', 'config: network', 'config: sshd', 'logs:']), found is not None and found.count(23)==2]
            if extra['ACTION']=='health_timeout':
                checks += [actual is not None and int(actual.group(2))==60000, found == [23,23], 'Stale file handle' in run.stdout]
            else:
                checks += [any(opcode!=23 for opcode in found)]
        ok = all(checks)
        print(f'case={n} server={mode} argv={argv} extra={extra} status={run.returncode} ops={found} {"PASS" if ok else "FAIL"}',flush=True)
        if not ok: failures.append(n)
    if failures: raise SystemExit('failed actual consumer cases: '+str(failures))
    print(f'PASS {len(cases)} actual startup/mode/protocol controls')
    if not args.mutants:
        return
    # Each altered copy must fail the named settle case through the real
    # runtime. The first is the native failure at 5e1512dd: on an
    # unaccounted boot logd's reconcile was refused -95 and it exited 75.
    late = {'EXEC_NAME':'ordinary','ACTION':'private_settle','SETTLE_CASE':'late'}
    mutants = [
        ('logger-startup-without-beat-legacy', 'runtime/src/fsd.rs', '(name == b"logd").then_some(beat)', 'None',
         {'EXEC_NAME': 'logd', 'ACTION': 'slow_first_boot', 'HOST_KEY_DELAY_TICKS': '6001'}),
        ('logger-startup-without-beat-private', 'runtime/src/fsd.rs', '(name == b"logd").then_some(beat)', 'None',
         {'EXEC_NAME': 'logd', 'ACTION': 'slow_first_boot', 'HOST_KEY_DELAY_TICKS': '6001', 'PRIVATE_STARTUP': '1'}),
        ('legacy-reconcile-unsupported', 'src/logd_request.rs', 'absd_runtime::fsd::reconcile_own_channel,', 'absd_runtime::fsd::reconcile_private_channel,', late),
        ('legacy-timeout-not-reconcilable', 'runtime/src/fsd.rs', '        sent = Some(seq);\n', '        let _ = seq;\n', late),
        ('legacy-reconcile-keeps-fence', 'runtime/src/fsd.rs', '    if result.is_ok() { state().fenced.retain(|fenced| *fenced != channel); }\n', '', late),
        ('legacy-reconcile-any-sequence', 'runtime/src/fsd.rs', '        if let Some(body) = inbox.take_for(seq) {\n            break if', '        if let absd_fsd::Taken::Frame { body, .. } = inbox.take() {\n            break if', dict(late, SETTLE_CASE='late_wrong')),
    ]
    for name, rel, old, new, extra in mutants:
        text = (ROOT/rel).read_text()
        assert text.count(old) == 1, name
        copy = work/'mutants'/name/Path(rel).name
        copy.parent.mkdir(parents=True, exist_ok=True)
        # Sibling modules (`#[path]` relative to the file) stay the originals.
        for sibling in (ROOT/rel).parent.iterdir():
            if sibling.name != copy.name and not (copy.parent/sibling.name).exists():
                (copy.parent/sibling.name).symlink_to(sibling)
        copy.write_text(text.replace(old, new, 1))
        compose({rel: copy})
        build = subprocess.run(['cargo','+1.95.0','build','--manifest-path',str(work/'Cargo.toml'),'--features','absd-host-fixture','--target','x86_64-unknown-linux-gnu','--offline'],env=env,capture_output=True,text=True)
        if build.returncode:
            raise SystemExit(name+' did not build: '+build.stderr[-2000:])
        run = subprocess.run([str(binary)],env=dict(env,SERVER_MODE='current',**extra),capture_output=True,text=True,timeout=15)
        (work/'mutants'/name/'run.log').write_text(run.stdout+run.stderr)
        if run.returncode == 0 or 'panicked at' not in run.stderr:
            raise SystemExit(name+' was not assertion-rejected')
        print('RED '+name+': '+extra.get('SETTLE_CASE', extra['ACTION']), flush=True)
    compose({})


if __name__=='__main__': main()
