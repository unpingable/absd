#!/usr/bin/env python3
"""Check the lab hooks' correspondence to the real native lifecycle."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sched = (root / 'src/sched.rs').read_text()
construct = sched[sched.index('unsafe fn spawn_from_budget'):sched.index('pub unsafe fn activate_spawn')]
claim = construct.index('crate::region_measurement::claim(frames, index, process)')
assert claim < construct.index('frames.admit(') < construct.index('load_process(')
refusal = construct[construct.index('&& frames.admit('):construct.index('if let Err(error)')]
assert refusal.index('crate::region_measurement::close(frames, process, None)') < refusal.index('table.refuse_construction(')
assert construct.index('crate::region_measurement::checkpoint(frames, process)') < construct.rindex('Ok(pid)')
release = sched[sched.index('unsafe fn release_resources'):sched.index('unsafe fn kernel_stack_used')]
assert release.index('crate::region_measurement::before_reclaim(frames, process)') < release.index('vm::destroy(')
assert release.index('frames.check_reclaimed(') < release.index('crate::region_measurement::close(frames, process, observed_stack_used)') < release.index('process.region_owner = None')
assert release.index('retire_reservation(') < release.index('crate::region_measurement::close(frames, process, observed_stack_used)')
assert release.index('let used = unsafe { kernel_stack_used(') < release.index('observed_stack_used = Some(used)') < release.index('frames.free(frame, FrameOwner::KernelStack(owner))')
assert release.index('process.cpu_owner.is_none()') < release.index('crate::region_measurement::before_reclaim(')
prepare = sched[sched.index('fn prepare(&mut self, index: usize)'):sched.index('fn spawn_ok(&mut self')]
assert prepare.index('crate::region_measurement::checkpoint(') < prepare.index('crate::smp_user::prepare_process(')
syscalls = (root / 'src/syscalls.rs').read_text()
mapping = syscalls[syscalls.index('unsafe fn syscall_map('):syscalls.index('unsafe fn syscall_unmap(')]
assert mapping.count('crate::region_measurement::checkpoint(') == 4
assert mapping.rindex('crate::region_measurement::checkpoint(') > mapping.index('stats().maps += 1')
unmapping = syscalls[syscalls.index('unsafe fn syscall_unmap('):syscalls.index('enum WaitOutcome')]
assert unmapping.count('crate::region_measurement::checkpoint(') == 1
assert unmapping.index('crate::region_measurement::checkpoint(') > unmapping.index('stats().unmaps += 1')
print('REGION OBSERVER NATIVE LIFECYCLE WIRING OK claim_before_backing=true full_departure_reclaim_before_close=true')
