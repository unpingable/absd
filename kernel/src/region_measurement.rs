//! Native glue for the lab-only observer. No resource/policy decisions.
use absd_kernel::memory::FrameAllocator;
use absd_kernel::process::{AddressSpace, Process};
use absd_kernel::region_observer::Error;
use absd_kernel::region_observer::wire::{self, Context, Metadata};

// The native caller holds the BKL. One bounded notice invalidates the whole
// occurrence; subsequent failures need not add serial pressure.
static mut REFUSAL_REPORTED: bool = false;

fn refuse(frames: &mut FrameAllocator, process: &Process, error: Error) {
    frames.observe_refuse(error);
    if unsafe { *core::ptr::addr_of!(REFUSAL_REPORTED) } {
        return;
    }
    unsafe {
        *core::ptr::addr_of_mut!(REFUSAL_REPORTED) = true;
    }
    let _ = wire::emit_refusal(process.identity(), error, crate::serial::com1_write);
}

fn context(process: &Process) -> Result<Context, Error> {
    crate::syscalls::boot_identity()
        .map(|boot| Context {
            boot,
            identity: process.identity(),
        })
        .ok_or(Error::BootUnavailable)
}

pub fn claim(frames: &mut FrameAllocator, slot: usize, process: &Process) {
    if let Err(error) = frames.observe_process_claim(slot, process) {
        refuse(frames, process, error);
        return;
    }
    // Track every owner, but emit only the admitted filesystem-consumer
    // surface. Boot construction probes must not flood the serial FIFO.
    if process.program != crate::sched::IMAGE_PROGRAM {
        return;
    }
    let result = context(process).and_then(|context| {
        wire::emit_claim(
            context,
            process.parent,
            process.program as u64,
            crate::serial::com1_write,
        )
    });
    if let Err(error) = result {
        refuse(frames, process, error);
    }
}

pub fn checkpoint(frames: &mut FrameAllocator, process: &Process) {
    if process.region_owner != Some(process.identity()) || process.region_plan.regions().is_empty()
    {
        refuse(frames, process, Error::Inconsistent);
        return;
    }
    let result = unsafe {
        crate::vm::observe_hierarchy(
            frames,
            &process.address_space,
            process.identity(),
            &process.region_plan,
        )
    };
    match result.and_then(|coverage| frames.observe_checkpoint(process.identity(), coverage)) {
        Ok(_) => {}
        Err(error) => refuse(frames, process, error),
    }
}

pub fn before_reclaim(frames: &mut FrameAllocator, process: &Process) {
    // Partial failed construction may own unlinked transient resources. Its
    // allocator peaks remain valid, but no coherent mapping is claimed.
    match frames.observe_snapshot(process.identity()) {
        Ok(snapshot)
            if snapshot.coverage.checkpoints > 0
                && process.address_space != AddressSpace::EMPTY =>
        {
            checkpoint(frames, process)
        }
        Ok(_) => {}
        Err(error) => refuse(frames, process, error),
    }
}

pub fn close(frames: &mut FrameAllocator, process: &Process, stack_used: Option<u64>) {
    let snapshot = match frames.observe_process_close(process) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            refuse(frames, process, error);
            return;
        }
    };
    if process.program != crate::sched::IMAGE_PROGRAM {
        return;
    }
    let metadata = Metadata {
        parent: process.parent,
        program: process.program as u64,
        published: process.published(),
        stack_used,
    };
    let result = context(process).and_then(|context| {
        wire::emit_summary(context, &snapshot, metadata, crate::serial::com1_write)
    });
    if let Err(error) = result {
        refuse(frames, process, error);
    }
}
