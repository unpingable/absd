#!/usr/bin/env python3
"""Actual shell/native control/local-console composition over bounded host IPC.

Build the console clearing dependency offline in the private fixture directory.
No shared-target writes, guest, network or modelled recovery producer.
The native syscall boundary alone uses host adapters. No SSH transport is tested.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]

def item(text,marker):
    start=text.index(marker);at=text.index('{',start);depth=1;end=at+1
    while depth:
        depth+=(text[end]=='{')-(text[end]=='}');end+=1
    return text[start:end]

def session_context_minters(root):
    """Every first-party source that calls a session-context constructor,
    by any path it could be named through (the type names are unique)."""
    found = {}
    for directory in ('ssh/src', 'served/src', 'served-core/src', 'src', 'fsd/src', 'sh/src', 'sftp/src'):
        for path in sorted((root / directory).rglob('*.rs')):
            calls = re.findall(r'\b(?:ConnectionIncarnation|RemoteSession)\s*::\s*new\b', path.read_text())
            if calls:
                found[str(path.relative_to(root))] = len(calls)
    return found


def declared_modules(path):
    """Read ordinary out-of-line declarations, including their real path attrs.

    Deliberately bounded to the declarations used by these source consumers;
    a missing declared file refuses the preparation rather than omitting it.
    """
    text=path.read_text()
    pattern=r'((?:^[ \t]*#\[[^\n]*\]\s*|^[ \t]*//[^\n]*\n)*)(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;'
    result={}
    for match in re.finditer(pattern,text,re.M):
        attrs,name=match.groups()
        explicit=re.search(r'#\[path\s*=\s*"([^"]+)"\]',attrs)
        if explicit:
            candidates=[path.parent/explicit.group(1)]
        else:
            base=path.parent if path.name in ('lib.rs','main.rs','mod.rs') else path.parent/path.stem
            candidates=[base/(name+'.rs'),base/name/'mod.rs']
        found=[p.resolve()for p in candidates if p.is_file()]
        if len(found)!=1:raise ValueError(f'unresolved module {path}: {name}')
        result[name]=found[0]
    return result

def copy_sources(source,seeds):
    pending=[ROOT/name for name in seeds];hashes={}
    while pending:
        path=pending.pop().resolve();name=str(path.relative_to(ROOT))
        if name in hashes:continue
        target=source/name;target.parent.mkdir(parents=True,exist_ok=True)
        data=path.read_bytes();target.write_bytes(data);hashes[name]=hashlib.sha256(data).hexdigest()
        pending.extend(declared_modules(path).values())
    return hashes

# Native Host methods this composition deliberately does not copy. Every other
# method of `impl Host for Absd` must be copied: a missing one silently falls
# back to the trait default (#179: recovery_entropy -> None) and could pass.
NOT_COPIED={
    'open_read':'fixture filesystem (temporary root)','open_write':'fixture filesystem (temporary root)',
    'is_dir':'fixture filesystem (temporary root)','run':'fixture refuses any external program',
    'is_executable':'fixture never starts an executable',
    'run_pipeline':'pipeline supervisor, outside the input slice','run_traced':'authority tracing, outside the input slice',
    'inspect':'authority tracing, outside the input slice','check':'authority tracing, outside the input slice',
    'access_run':'attenuated native launch, outside the input slice',
    'last_crash':'crash records, outside the input slice',
    'pause':'svc builtin wait between outcome polls, outside the input slice',
    'start_job':'native process launch is covered by the launcher fixture',
    'jobs':'there are no native children in this fixture',
    'wait_job':'there are no native children in this fixture',
    'kill_job':'there are no native children in this fixture',
    'report_job_faults':'there are no native children in this fixture',
    'end_jobs':'there are no native children in this fixture'}


def host_impl_methods(host):
    start=host.index('impl Host for Absd {');depth=0
    for end,ch in enumerate(host[start:],start):
        if ch=='{':depth+=1
        elif ch=='}':
            depth-=1
            if depth==0:break
    return set(re.findall(r'\n    fn (\w+)\(',host[start:end]))

def check_host_wiring(host,wanted):
    native=host_impl_methods(host)
    missing=sorted(native-set(wanted)-set(NOT_COPIED))
    if missing:raise RuntimeError('native Host methods not copied into the composition: '+', '.join(missing))
    for name in ('input_quarantine','recovery_entropy'):
        if name not in native:raise RuntimeError('native Host lacks '+name)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,help='retain results here; otherwise use scoped temporary output')
    parser.add_argument('--deps',type=Path,required=True)
    parser.add_argument('--conch',type=Path)
    parser.add_argument('--glob',type=Path)
    parser.add_argument('--utils',type=Path)
    parser.add_argument('--case',action='append',default=[])
    parser.add_argument('--toolchain',default='1.95.0',help='installed rustc matching the supplied rlibs')
    args=parser.parse_args()
    for name, crate in [('conch', 'conch_parser'), ('glob', 'glob')]:
        if getattr(args, name) is None:
            matches = sorted(args.deps.glob('lib' + crate + '-*.rlib'))
            if len(matches) != 1 or not matches[0].is_file():
                parser.exit(1, f'composition: expected one matching {name} rlib\n')
            setattr(args, name, matches[0])
    if args.utils is None:
        matches = []
        for path in sorted(args.deps.glob('libabsd_utils-*.rlib')):
            fingerprint = args.deps.parent / '.fingerprint' / path.stem.removeprefix('lib').replace('_', '-') / 'lib-absd_utils.json'
            if fingerprint.is_file() and json.loads(fingerprint.read_text())['deps'] == []:
                matches.append(path)
        if len(matches) != 1:
            parser.exit(1, 'composition: expected one host absd_utils rlib\n')
        args.utils = matches[0]
    if args.out is not None:
        exercise(args, args.out.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='plain-composition-') as work:
            exercise(args, Path(work) / 'cases')


def exercise(args, out):
    out.mkdir(parents=True,exist_ok=False)
    source=out/'source'
    fixture_text=(ROOT/'scripts/fixtures/plain_input_session_composition.rs').read_text()
    names=re.findall(r'@SOURCE@/([^"\n]+)',fixture_text)
    # These are projection consumers, not a parallel dependency inventory.
    names+=['src/sh_host.rs','served-core/src/session.rs','served-core/src/config_owner.rs']
    # Seed the actual consumers; derive their transitive source sets from
    # module declarations rather than maintaining a parallel file list.
    host_modules=declared_modules(ROOT/'src/sh_host.rs')
    ssh_modules=declared_modules(ROOT/'served/src/main.rs')
    terminal_modules=declared_modules(ROOT/'ssh/terminal/src/lib.rs')
    core_modules=declared_modules(ROOT/'served-core/src/lib.rs')
    available={**terminal_modules,**core_modules,**ssh_modules,**host_modules}
    host_text=(ROOT/'src/sh_host.rs').read_text()
    conn_text=(ROOT/'served-core/src/session.rs').read_text()
    consumers='\n'.join(item(host_text,m)for m in ['pub struct Absd','impl Absd','struct Control','enum Heard','impl Control','impl Drop for Control'])
    prompt_reader = ['struct PromptRead', "impl io::Read for PromptRead", 'fn kernel_error(', 'fn kernel_result<T>']
    consumers += '\n' + '\n'.join(item(host_text, marker) for marker in prompt_reader)
    consumers+='\n'+'\n'.join(item(conn_text,m)for m in ['pub enum Exit','pub trait SessionChild','pub trait Spawner'])
    consumers+='\n'+(ROOT/'served-core/src/local_console.rs').read_text()
    fixture_text=(ROOT/'scripts/fixtures/plain_input_session_composition.rs').read_text()
    supplied=set(re.findall(r'\bmod\s+(\w+)',fixture_text))
    extra={}
    while True:
        needed={name:path for name,path in available.items()
                if name not in supplied and name not in extra and re.search(r'\b'+re.escape(name)+r'::',consumers)}
        if not needed:break
        extra.update(needed)
        for name,path in needed.items():
            text=path.read_text()
            if name=='sh_foreground':
                text='use super::key_wire::{self as wire,Decoder,Direction,Frame};'+ '\n'.join(
                    item(text,marker)for marker in ['fn error(','pub fn decode_event(','pub fn encoded('])
            consumers+='\n'+text
    hashes=copy_sources(source,names+[str(p.relative_to(ROOT))for p in extra.values()])
    # Compile the exact completion modules used by PromptRead on ABSD.
    # The host harness enables their declarations without the whole test cfg.
    shell_copy = source / 'sh/src/lib.rs'
    shell_text = shell_copy.read_text()
    shell_text, enabled = re.subn(
        r'#\[cfg\(any\(target_os = "absd", test\)\)\]\n'
        r'((?:#\[[^\n]+\]\n)*pub mod (?:path_)?completion;)',
        r'\1', shell_text,
    )
    if enabled != 2:
        raise RuntimeError('composition: expected the two guarded completion modules')
    shell_copy.write_text(shell_text)
    console_copy = source / 'served-core/src/local_console.rs'
    console_text, console_enabled = re.subn(r'#\[cfg\(test\)\]\n(\s*pub fn input)', r'\1', console_copy.read_text())
    if console_enabled != 1:
        raise RuntimeError('composition: expected the test-only console input method')
    console_copy.write_text(console_text)
    host=(source/'src/sh_host.rs').read_text();conn=(source/'served-core/src/session.rs').read_text()
    traits='\n'.join(item(conn,marker)for marker in ['pub enum Command','pub enum Exit','pub trait SessionChild','pub enum ControlRequest','pub enum MachineRequest','pub fn machine_request','pub enum Cancelled','pub trait PendingStart','pub enum Start','pub trait Spawner','pub fn program_name'])
    native='\n'.join(item(host,marker)for marker in ['pub struct Absd','impl Absd','struct Control','enum Heard','impl Control','impl Drop for Control'])
    native += '\n' + '\n'.join(item(host, marker) for marker in prompt_reader)
    if 'fn wait_plain_cancel(' in host and 'fn wait_plain_cancel(' not in native:
        native+='\nimpl Absd{'+item(host,'fn wait_plain_cancel(')+'}'
    wanted=['prompt_cancelled','terminal_size','command_candidates','prompt_text','prompt_input','input_limit_notice','refuse_interactive_input','input_quarantine','recovery_entropy','discard_pending_input','set_interrupt_disposition','interrupted','read_interactive','read_prompt','session_request','line_read','termination_requested','ended',
            'graphical_pointer_source','graphical_ps2_resyncs','sound_device','sound_underruns']
    methods='\n'.join(item(host,'fn '+name+'(')for name in wanted if 'fn '+name+'(' in host)
    check_host_wiring(host,wanted)
    origin=item((source/'served-core/src/config_owner.rs').read_text(),
                '#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct Origin')
    fixture=(ROOT/'scripts/fixtures/plain_input_session_composition.rs').read_text()
    declarations=[]
    for name,path in extra.items():
        copied=source/path.relative_to(ROOT)
        if name=='sh_foreground':
            # Only these codecs are consumed by the extracted Control. The
            # pipeline supervisor is outside this local-console slice.
            text=copied.read_text()
            declarations.append('mod sh_foreground {use std::io; use super::key_wire::{self as wire,Decoder,Direction,Frame};'+
                '\n'.join(item(text,marker)for marker in ["fn error(","pub fn decode_event(","pub fn encoded("])+"}")
        else:
            declarations.append('#[path='+json.dumps(str(copied))+']mod '+name+';')
    fixture=fixture.replace('mod native{', 'mod native{use crate::{sh_prompt,'+','.join(name for name in extra if name in host_modules)+'};',1)
    fixture=fixture.replace('use std::{', '\n'.join(declarations)+'\nuse std::{',1)
    for key,value in {'@SOURCE@':str(source),'@CONN_TRAITS@':traits,'@NATIVE_STRUCTS@':native,'@NATIVE_METHODS@':methods,'@CONFIG_ORIGIN@':origin}.items():fixture=fixture.replace(key,value)
    file=out/'composition.rs';file.write_text(fixture)
    # Manager clears its login buffers and verifies them with the served-core
    # workspace's locked crates. The preceding shell build supplies only the
    # three shell dependencies.
    packages = {'zeroize': 'zeroize', 'absd-fsd': 'absd_fsd', 'base64': 'base64',
                'sha2@0.11.0': 'sha2', 'getrandom': 'getrandom'}
    command = ['cargo', '+' + args.toolchain, 'build', '--offline', '--locked',
               '--manifest-path', str(ROOT/'served-core/Cargo.toml'),
               '--target', 'x86_64-unknown-linux-gnu', '--target-dir', str(out/'cargo')]
    for package in packages:
        command += ['-p', package]
    command.append('--message-format=json')
    built = subprocess.run(command, check=True, capture_output=True, text=True)
    (out/'cargo-build.json').write_text(built.stdout)
    artifacts = {}
    for line in built.stdout.splitlines():
        message = json.loads(line)
        if message.get('reason') == 'compiler-artifact' and message['target']['name'] in packages.values():
            names = [name for name in message['filenames'] if name.endswith('.rlib')]
            if len(names) == 1:
                artifacts[message['target']['name']] = Path(names[0])
    if set(artifacts) != set(packages.values()):
        raise RuntimeError(f'composition: missing dependency artifacts: {set(artifacts)}')
    target_deps = out/'cargo/x86_64-unknown-linux-gnu/debug/deps'
    host_deps = out/'cargo/debug/deps'
    # Cargo can enable the derive feature through the dependency graph.
    # The proc macro runs on the host, separate from the target rlib.
    clearing = [*artifacts.values(), *sorted(host_deps.glob('lib*.so')), ROOT/'served-core/Cargo.lock']
    binding=dict(toolchain=args.toolchain,test_sha256={name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in ['scripts/test-plain-input-session-composition.py','scripts/fixtures/plain_input_session_composition.rs']},source_sha256=hashes,generated_sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
                 dependencies={str(p):hashlib.sha256(p.read_bytes()).hexdigest()for p in [args.conch,args.glob,args.utils,*clearing]},
                 configuration_origin_binding='Exact production Origin declaration, including derives, extracted from the hashed copied config_owner.rs. No configuration state machine or authority decision is substituted or claimed tested.',
                 upstream_queue_binding='Local POSIX FIONREAD==0 acquired after bounded 128-byte ingress; failures nonempty. The adapter passes this observation to the actual Manager poll. Native local_step source is hashed but its kernel pipe_info syscall is not executed by this host test.',
                 scope='Actual shell.session/native control methods/one-byte input/local Manager/TTY; host syscall adapters only; no SSH transport claim. nonpty-* cases replace sshd with its non-PTY INPUT_MODE reply (status 0, empty capability; ssh/src/conn.rs) and getrandom_0_2 with /dev/urandom; the native recovery_entropy and input_quarantine bodies are the copied production methods')
    binding['completion_projection'] = {
        'reason': 'Enable the ABSD completion module declarations for the actual prompt multiplexer.',
        'generated_shell_lib_sha256': hashlib.sha256(shell_copy.read_bytes()).hexdigest(),
        'generated_local_console_sha256': hashlib.sha256(console_copy.read_bytes()).hexdigest(),
    }
    (out/'SOURCE-BINDING.json').write_text(json.dumps(binding,indent=2)+'\n')
    (out/'compiler.txt').write_bytes(subprocess.run(['rustc','+'+args.toolchain,'-vV'],check=True,stdout=subprocess.PIPE).stdout)
    compiler = ['rustc', '+' + args.toolchain, '--edition=2024', str(file),
                '--extern', 'conch_parser=' + str(args.conch), '--extern', 'glob=' + str(args.glob),
                '--extern', 'absd_utils=' + str(args.utils),
                '-L', 'dependency=' + str(args.deps), '-L', 'dependency=' + str(target_deps),
                '-L', 'dependency=' + str(host_deps)]
    for name, path in artifacts.items():
        compiler += ['--extern', name + '=' + str(path)]
    with (out/'compile.log').open('wb')as log:
        subprocess.run(compiler + ['-o', str(out/'composition')], stdout=log,
                       stderr=subprocess.STDOUT, check=True)
    probe = subprocess.run(compiler + ['--cfg=probe_session_context_visibility', '--error-format=json',
                                       '--emit=metadata', '-o', str(out/'visibility.rmeta')],
                           capture_output=True, check=False)
    (out/'visibility.log').write_bytes(probe.stderr)
    errors = [(diagnostic['code']['code'] if diagnostic['code'] else None,
               tuple(span['text'][0]['text'].strip() for span in diagnostic['spans'] if span['is_primary']))
              for diagnostic in map(json.loads, probe.stderr.splitlines())
              if diagnostic['level'] == 'error' and diagnostic['spans']]
    # 44cf2e91d separated the library frontend from the sshd binary.
    # Use the frontend's re-export of the core Class in the probe. The
    # core constructors cross crates, but the incarnation field is private.
    expected = [
        ('E0423', ('let _ = ConnectionIncarnation(());',)),
    ]
    if probe.returncode != 1 or sorted(errors, key=repr) != sorted(expected, key=repr):
        raise RuntimeError(f'session context visibility probe did not refuse direct construction: {errors}')
    minters = session_context_minters(ROOT)
    # Both connection implementations mint sessions. Their context
    # modules also construct them in unit tests.
    connections = {'ssh/src/conn.rs', 'ssh/src/frontend/conn.rs'}
    allowed = connections | {'served-core/src/session_context.rs', 'ssh/src/conn/session_context.rs'}
    if not connections.issubset(minters) or set(minters) - allowed:
        raise RuntimeError(f'unexpected session context minters: {minters}')
    print('SSH SESSION CONTEXT VISIBILITY OK')
    cases=args.case or ['local-heredoc','local-quote','local-stale','local-end','local-disconnect','local-backlog','nonpty-recovery','nonpty-noentropy']
    results=[]
    for case in cases:
        frontend,scenario=case.split('-',1)
        if frontend not in ('local','nonpty'): raise ValueError('only the local-console and non-PTY shell slices are in scope')
        with (out/(case+'.log')).open('wb')as log:
            child=subprocess.run([str(out/'composition'),frontend,scenario,str(out/(case+'.effects'))],stdout=log,stderr=subprocess.STDOUT,timeout=45)
        results.append(dict(case=case,exit_code=child.returncode))
        (out/'RESULTS.json').write_text(json.dumps(results,indent=2)+'\n')
        if child.returncode:raise RuntimeError('composition control failed: '+case)
    print(json.dumps(dict(scope=binding['scope'],cases=results,result='PASS')))

if __name__=='__main__':main()
