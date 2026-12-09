use absd_user::Console;
use core::fmt;

pub(super) fn report(
    console: Console,
    step: &str,
    generation: Option<u64>,
    phase: impl fmt::Display,
) {
    let _ = match generation {
        Some(generation) => console.line(format_args!(
            "init: FAILED at {step} generation={generation} phase={phase}\n"
        )),
        None => console.line(format_args!(
            "init: FAILED at {step} generation=none phase={phase}\n"
        )),
    };
}
