#![feature(restricted_std)]
//! Scoped, read-only ABSD accusations. Linux Alibi remains independent.
#[path = "../alibi_collect.rs"]
mod acquire;
#[cfg(target_os = "absd")]
#[path = "../item_command.rs"]
mod item_command;
#[path = "../alibi.rs"]
mod model;
#[path = "../alibi_worker_collect.rs"]
mod sshd_acquire;
use std::io::Write;
fn diagnostic(text: &str) {
    let _ = writeln!(std::io::stderr(), "alibi: {text}");
}
fn main() {
    absd_runtime::link_anchor();
    let mut argv = std::env::args();
    let _invoked_as = argv.next().unwrap_or_default();
    let args: Vec<_> = argv.collect();
    #[cfg(target_os = "absd")]
    {
        let item_args = if args.first().is_some_and(|arg| arg == "check") {
            &args[1..]
        } else {
            &args[..]
        };
        if item_args.first().is_some_and(|arg| arg == "item") {
            use absd_runtime::observation::item::Question;
            let question = if std::path::Path::new(&_invoked_as)
                .file_name()
                .is_some_and(|name| name == "why")
            {
                Question::Why
            } else {
                Question::Alibi
            };
            item_command::run(question, item_args);
        }
    }
    let options = match model::options(&args) {
        Ok(o) => o,
        Err(e) => {
            diagnostic(e);
            std::process::exit(64);
        }
    };
    let (output, status) = if options.explain {
        (model::explain(&options), 0)
    } else {
        let facts = acquire::collect(
            &options.questions,
            absd_runtime::ticks,
            absd_runtime::boot_id,
            || absd_runtime::observation::read(256),
            |left| {
                if absd_runtime::fsd::active() {
                    // Runtime and model share exactly the same SPACE payload type.
                    absd_runtime::fsd::space_within(left).map(|s| model::Space {
                        block_bytes: s.block_bytes,
                        data_blocks: s.data_blocks,
                        free_blocks: s.free_blocks,
                        filesystem_id: s.filesystem_id,
                        commit: s.commit,
                    })
                } else {
                    Err(-2)
                }
            },
            |left| {
                Ok(sshd_acquire::collect(
                    left,
                    absd_runtime::ticks,
                    || {
                        absd_runtime::observation::capacity().map(|c| sshd_acquire::Capacity {
                            processes: c.processes,
                            handles_per_process: c.handles_per_process,
                            spawn_handles: c.spawn_handles,
                            pipes: c.pipes,
                            cells: c.cells,
                        })
                    },
                    |slot| absd_runtime::observation::read(slot),
                    |cursor| {
                        let mut raw = absd_runtime::kernel_log::Cursor::at(cursor.next());
                        let read = absd_runtime::kernel_log::read(&mut raw)?;
                        cursor.0 = raw.next();
                        Ok(sshd_acquire::Read {
                            record: read.record.map(|r| sshd_acquire::Record {
                                sequence: r.sequence,
                                ticks: r.ticks,
                                severity: r.severity,
                                flags: r.flags,
                                source: r.source,
                                source_len: r.source_len,
                                message: r.message,
                                len: r.len,
                            }),
                            next: read.next,
                            oldest: read.oldest,
                            end: read.end,
                            lost: read.lost,
                            producer_dropped: read.producer_dropped,
                        })
                    },
                ))
            },
        );
        let findings = acquire::decide(&facts, &options.questions, absd_runtime::ticks);
        (
            model::render(
                &facts,
                &findings,
                if options.json {
                    model::Output::Json
                } else if options.verbose {
                    model::Output::Verbose
                } else {
                    model::Output::Human
                },
            ),
            model::exit_status(&findings),
        )
    };
    let status = match output {
        Ok(bytes) => match model::write_output(&mut std::io::stdout(), &bytes) {
            Ok(()) => status,
            Err(_) => {
                diagnostic("output failed; no complete receipt");
                74
            }
        },
        Err(reason) => {
            diagnostic(reason);
            74
        }
    };
    std::process::exit(status.into());
}
