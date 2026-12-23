#!/usr/bin/env python3
"""Actual shell pipeline foreground failure boundaries with explicit host substitutions."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
def item(source,marker):
 start=source.index(marker);end=source.index('{',start)+1;depth=1
 while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
 return source[start:end]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True)
p.add_argument('--remove-latched-interrupt-priority', action='store_true')
a=p.parse_args();a.work.mkdir(parents=True,exist_ok=True)
host=ROOT/'src/sh_host.rs';source=host.read_text();fixture=ROOT/'tests/fixtures/shell_foreground.rs.in'
shell=ROOT/'sh/src/lib.rs'
config_bounds=ROOT/'fsd/src/config_components.rs'
paths={
 'CONTROL':ROOT/'served-core/src/control.rs',
 'CHILD_ENDPOINTS':ROOT/'runtime/src/child_endpoints.rs',
 'FOREGROUND':ROOT/'runtime/src/foreground.rs',
 'KEYBOARD_WIRE':ROOT/'runtime/src/keyboard_wire.rs',
 'SH_KEYBOARD':ROOT/'src/sh_keyboard.rs',
 'SH_FOREGROUND':ROOT/'src/sh_foreground.rs',
}
code=fixture.read_text()
for name,path in paths.items():code=code.replace('@'+name+'@',str(path))
package_launch=(item(source,'struct GraphicalPackage {')+item(source,'impl GraphicalPackage {')
                +item(source,'impl Drop for GraphicalPackage {'))
code=code.replace('@GRAPHICAL_PACKAGE@',package_launch)
package_control=source[source.index('struct PkgControl {'):source.index('impl Drop for PkgControl {')]
package_control+=item(source,'impl Drop for PkgControl {')
code=code.replace('@PACKAGE_CONTROL@',package_control)
code=code.replace('@PACKAGE_LAUNCH@',item(shell.read_text(),'pub fn package_launch('))
for marker, placeholder in [
    ('fn forced_exit(', '@FORCED_EXIT@'),
    ('fn retire_pkg_controls(', '@RETIRE_PACKAGE@'),
    ('fn submit_end_children(', '@SUBMIT_END@'),
    ('fn reap_ended_children(', '@REAP_ENDED@'),
    ('pub enum InterruptDisposition {', '@INTERRUPT_DISPOSITION@'),
    ('pub enum JobId {', '@JOB_ID@'),
    ('fn execution_event(', '@EXECUTION_EVENT@'),
    ('fn set_interrupt_disposition(', '@SET_INTERRUPT_DISPOSITION@'),
    ('fn interrupted(', '@INTERRUPTED@'),
    ('struct Background {', '@BACKGROUND@'),
    ('impl Background {', '@BACKGROUND_IMPL@'),
    ('fn advance_background(', '@ADVANCE_BACKGROUND@'),
    ('fn refresh_jobs(', '@REFRESH_JOBS@'),
    ('fn end_background_children(', '@END_BACKGROUND_CHILDREN@'),
    ('fn end_jobs(', '@END_JOBS@'),
    ('fn kill_job(', '@KILL_JOB@'),
    ('fn wait_job(', '@WAIT_JOB@'),
    ('fn jobs(', '@JOBS@'),
    ('fn report_job_faults(', '@REPORT_JOB_FAULTS@'),
    ('fn run_pipeline(', '@RUN_PIPELINE@'),
    ('fn exit_of(', '@EXIT_OF@'),
    ('fn append_cleanup_error(', '@APPEND_CLEANUP@'),
    ('fn strict_end_children(', '@STRICT_CLEANUP@'),
    ('fn supervise(', '@SUPERVISE@'),
]:
 definition = (ROOT/'sh/src/lib.rs').read_text() if marker.startswith('pub enum') else source
 extracted = item(definition,marker)
 if marker == 'fn execution_event(' and a.remove_latched_interrupt_priority:
  guard = 'if self.prompt_cancelled && !matches!(heard, Heard::End | Heard::Gone) {'
  if extracted.count(guard) != 1:
   raise RuntimeError('latched interrupt guard changed')
  extracted = extracted.replace(guard, 'if self.prompt_cancelled && !matches!(heard, Heard::End | Heard::Gone | Heard::Foreground(_)) {')
 code=code.replace(placeholder,extracted)
(a.work/'SOURCE.json').write_text(json.dumps({'scope':__doc__,'sha256':{str(path):hashlib.sha256(path.read_bytes()).hexdigest()for path in [*paths.values(),host,shell,config_bounds,fixture,Path(__file__)]}},indent=2)+'\n')
rust=a.work/'shell-foreground.rs';binary=a.work/'shell-foreground';rust.write_text(code)
compiled=subprocess.run(['rustc','+1.95.0','--edition=2024','--test',str(rust),'-o',str(binary)],capture_output=True,text=True)
(a.work/'compile.log').write_text(compiled.stdout+compiled.stderr)
if compiled.returncode:raise RuntimeError('shell foreground fixture did not compile; see compile.log')
test_command = [str(binary), '--test-threads=1']
if a.remove_latched_interrupt_priority:
 test_command.extend(['--exact', 'forced_interrupt_revokes_before_an_unresponsive_present_can_end'])
run=subprocess.run(test_command,capture_output=True,text=True,timeout=20)
(a.work/'run.log').write_text(run.stdout+run.stderr)
if run.returncode:raise RuntimeError('shell foreground boundary failed; see run.log')
print('PASS actual shell foreground peer-close, arm-refusal, and cleanup boundaries',flush=True)
