//! The `survey bind-plan` boot: prints the binding plan
//! (`absd_kernel::bind_plan`, docs/GENERIC-X86.md) in place of the survey
//! summary, from the facts `crate::bind::collect` gathers: the collector an
//! ordinary boot's arming seam decides from, with the same request words.
//!
//! Reads only (see src/bind.rs). It runs with the survey guard armed
//! (`survey::forbid`), so a PCI claim, a configuration write or a block
//! probe reached from here is a panic. The plan boot binds nothing: Bus
//! Master Enable bits firmware left set are reported and left as found.
//!
//! The plan and an ordinary boot with the same words agree: the plan
//! checks the selections as the ordinary boot does (a refusal is printed,
//! not acted on) and states, per as-found master, what the ordinary boot's
//! quiesce would do (`bind_admit::plan_quiesce`, the same `disposition`).

use absd_kernel::bind_admit;
use absd_kernel::bind_plan::{self, Screen, SelectionNote};

use crate::serial::{self, Serial, write};
use crate::{bind, dma, framebuffer};

/// Prints the plan and ends the boot. Never returns to the ordinary path.
pub fn run(info: *const u8, total_size: usize) -> ! {
    dma::snapshot_inherited();
    let facts = bind::collect(info, total_size);
    let (mut summary, entries) = bind::plan(&facts);
    if let Err((selected, why)) = bind_admit::check_selections(&facts, bind_plan::TABLE) {
        summary.selection_refused = Some(SelectionNote {
            driver: selected.driver,
            at: selected.at,
            why,
        });
    }
    serial::record_only(|| {
        summary.quiesce = Some(bind_admit::plan_quiesce(
            bind_plan::TABLE,
            &facts,
            bind::quiesce_scope(),
            |function, disposition| {
                let _ = bind_admit::plan_record(&mut Serial, function, disposition);
            },
        ));
    });
    let screen = framebuffer::summary();
    serial::record_only(|| {
        let _ = bind_plan::render_records(entries, &mut Serial);
    });
    let _ = bind_plan::render(
        &summary,
        entries,
        screen.map(|screen| Screen {
            columns: screen.columns,
            rows: screen.rows,
        }),
        &mut Serial,
    );
    write("BIND PLAN COMPLETE\n");
    write("ABSD BOOT OK\n");
    write("SAFE TO POWER OFF\n");
    crate::exit_qemu(0)
}
