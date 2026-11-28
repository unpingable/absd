#!/usr/bin/env python3
"""Run actual escrow/pipe/handle modules and focused r9 refusal mutants.
Common ABI and keyboard types are linked from the pinned host kernel build.
This is bounded host state/ownership evidence, never native scheduling proof.
"""
import argparse, hashlib, json, os, subprocess
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--work', type=Path, required=True)
a = p.parse_args(); a.work.mkdir(parents=True, exist_ok=False)
env = dict(os.environ, CARGO_PROFILE_DEV_PANIC='unwind')
build = subprocess.run(['cargo','build','--lib','--offline','--message-format=json'], cwd=ROOT, env=env, text=True, capture_output=True)
(a.work/'library-build.log').write_text(build.stdout+build.stderr)
if build.returncode: raise SystemExit(build.returncode)
records = [json.loads(line) for line in build.stdout.splitlines()]
def library(name):
    record = next(r for r in records if r.get('reason')=='compiler-artifact' and r.get('target',{}).get('name')==name)
    return next(Path(f) for f in record['filenames'] if f.endswith('.rlib'))
kernel, abi = library('absd_kernel'), library('absd_abi')
kernel_record = next(r for r in records if r.get('reason')=='compiler-artifact' and r.get('target',{}).get('name')=='absd_kernel')
dependencies = next(Path(f).parent for f in kernel_record['filenames'] if f.endswith('.rmeta'))
inputs = ['src/fsd_escrow.rs','src/fsd_escrow/tests.rs','src/object.rs','src/handle.rs','tests/fixtures/fsd-target-v1.hex','tests/fixtures/fsd-reservation-v1.hex','tests/fixtures/fsd-prepared-v1.hex','tests/fixtures/fsd-status-v1.hex']
sources = {name:(ROOT/name).read_text() for name in inputs}
(a.work/'SOURCE.json').write_text(json.dumps({'revision':subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(),'sources':{name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in inputs+[str(Path(__file__).relative_to(ROOT))]},'kernel_library_sha256':hashlib.sha256(kernel.read_bytes()).hexdigest(),'abi_library_sha256':hashlib.sha256(abi.read_bytes()).hexdigest(),'scope':'actual copied escrow/object/handle modules and unit schedules (test-module lookup path adapted only); linked common ABI/keyboard types; no native producer or CPU effects'},indent=2)+'\n')
mutants = [
 ('observe-expires-all-rows','src/fsd_escrow.rs','if matches!(view.phase, Phase::Preparing | Phase::Ready) && now >= view.deadline {\n            self.cancel_row(slot, CancelReason::Expired)?;','if matches!(view.phase,Phase::Preparing|Phase::Ready) && now>=view.deadline {\n            self.expire(now)?;','one_row_observation_does_not_expire_another'),
 ('observe-skips-expiry','src/fsd_escrow.rs','if matches!(view.phase, Phase::Preparing | Phase::Ready) && now >= view.deadline {\n            self.cancel_row(slot, CancelReason::Expired)?;','if false && matches!(view.phase,Phase::Preparing|Phase::Ready) && now>=view.deadline {\n            self.cancel_row(slot, CancelReason::Expired)?;','indexed_observation_expires'),
 ('commit-erases-retired-receipt','src/fsd_escrow.rs','self.rows[reference.slot as usize].phase = Phase::Retired;','        self.rows[reference.slot as usize].ever_committed = false;\n        self.rows[reference.slot as usize].phase = Phase::Retired;','commit_receipt_survives_retirement'),
 ('finish-ignores-zero-right-keeper','src/object.rs','pipe.refs != 2','false','finish_requires_exact_fresh_two_reference_transport_objects'),
 ('finish-ignores-payload','src/object.rs','pipe.len != 0','false','finish_requires_exact_fresh_two_reference_transport_objects'),
 ('finish-ignores-charge','src/object.rs','pipe.charge != Some(charge)','false','finish_requires_exact_fresh_two_reference_transport_objects'),
 ('early-commit','src/fsd_escrow.rs','Phase::Ready => {}','            Phase::Preparing | Phase::Ready => {}','preparing_charges_before_effects'),
 ('erase-unknown-root','src/fsd_escrow.rs','if !effects_settled && !never_had_child_effects {','if false && !effects_settled && !never_had_child_effects {','r9_empty_endpoint_metadata'),
 ('empty-metadata-is-closed','src/fsd_escrow.rs','if !objects_gone(view).map_err(|_| Error::ClosureUnknown)? {','if view.pipes.is_some() && !objects_gone(view).map_err(|_| Error::ClosureUnknown)? {','r9_empty_endpoint_metadata'),
 ('late-finish-resurrection','src/fsd_escrow.rs','            Phase::Preparing => {}\n            _ => return Err(Error::NotPreparing),','            Phase::Preparing => {},\n            Phase::Cancelled(_) => {},\n            _ => return Err(Error::NotPreparing),','preparing_charges_before_effects'),
 ('finish-extends-deadline','src/fsd_escrow.rs','metadata.finish_digest = Some(finish_digest);','        metadata.finish_digest = Some(finish_digest);\n        metadata.deadline = now + RESERVATION_TICKS;','preparing_charges_before_effects'),
 ('quota-split-by-reservation','src/object.rs','held.class == charge.class && held.account == charge.account','held == charge','fsd_reservation_census'),
 ('third-physical-object','src/object.rs','self.lease_live(account, reference) >= 2','self.lease_live(account, reference) >= usize::MAX','fsd_reservation_census'),
 ('ignore-reservation-issue','src/object.rs','held.reservation == Some(reference)','held.reservation.is_some_and(|r| r.slot == reference.slot)','fsd_reservation_census'),
]
for mutation in [None]+mutants:
    name = mutation[0] if mutation else 'production'
    case = a.work/name; case.mkdir()
    for filename, original in sources.items():
        content = original
        if filename == 'src/fsd_escrow.rs':
            # Only the test-module lookup changes for this extracted crate.
            content = content.replace('mod tests;', '#[path="fsd_escrow/tests.rs"] mod tests;')
        if mutation and filename==mutation[1]:
            assert content.count(mutation[2])==1, name
            content = content.replace(mutation[2],mutation[3],1)
        out=case/filename;out.parent.mkdir(parents=True,exist_ok=True);out.write_text(content)
    root=case/'fixture.rs'
    root.write_text('''#![allow(dead_code,unexpected_cfgs)]
pub use absd_kernel::{keyboard,keyboard_control};
pub mod syscall { pub use absd_abi::syscall::*; }
#[path="src/fsd_escrow.rs"] pub mod fsd_escrow;
#[path="src/object.rs"] pub mod object;
#[path="src/handle.rs"] pub mod handle;
''')
    compiled=subprocess.run(['rustc','--edition=2024','--test',str(root),'--extern','absd_kernel='+str(kernel),'--extern','absd_abi='+str(abi),'-L','dependency='+str(dependencies),'-o',str(case/'fixture')],text=True,capture_output=True)
    (case/'compile.log').write_text(compiled.stdout+compiled.stderr)
    if compiled.returncode: raise RuntimeError(name+' did not compile; see '+str(case/'compile.log'))
    command=[str(case/'fixture'),'--test-threads=1']
    if mutation:command.append(mutation[4])
    run=subprocess.run(command,text=True,capture_output=True)
    (case/'run.log').write_text(run.stdout+run.stderr)
    if mutation:
        if run.returncode!=101 or 'panicked at' not in run.stdout+run.stderr:raise RuntimeError(name+' was not rejected by an assertion')
        print('RED '+name+': required assertion rejects the altered transition',flush=True)
    else:
        if run.returncode:raise RuntimeError('production failed; see '+str(case/'run.log'))
        print('PASS actual escrow/object/handle host schedules',flush=True)
print('PASS r9 host modules and fourteen negative controls; early-commit mutant checks required refusal classification, not a native publication race',flush=True)
