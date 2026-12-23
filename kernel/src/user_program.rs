//! Ordinary, separately linked ELF64 programs embedded for the current
//! filesystem-free boot stage. `spawn` names a program by its index here.

pub struct EmbeddedProgram {
    pub name: &'static str,
    pub bytes: &'static [u8],
}

// #188 slice 4: the ordinary catalog embeds only the four demonstrations
// (hello-b, exit7, sleeper, trap) and the production consumers. Every other
// suite program is embedded only with test-init; its slot stays, empty and
// named "reserved", so all ABI numbers are fixed and the existing empty-image
// validation refuses a spawn. The portability profile (build.rs, supplied
// ABSD_PORTABILITY_ELF) also keeps hello-a and fault.
#[cfg(feature = "test-init")]
macro_rules! suite_program {
    ($name:literal, $elf:literal) => {
        EmbeddedProgram {
            name: $name,
            bytes: include_bytes!(env!($elf)),
        }
    };
}
#[cfg(not(feature = "test-init"))]
macro_rules! suite_program {
    ($name:literal, $elf:literal) => {
        EmbeddedProgram {
            name: "reserved",
            bytes: &[],
        }
    };
}
#[cfg(any(feature = "test-init", absd_portability))]
macro_rules! portability_program {
    ($name:literal, $elf:literal) => {
        EmbeddedProgram {
            name: $name,
            bytes: include_bytes!(env!($elf)),
        }
    };
}
#[cfg(not(any(feature = "test-init", absd_portability)))]
macro_rules! portability_program {
    ($name:literal, $elf:literal) => {
        EmbeddedProgram {
            name: "reserved",
            bytes: &[],
        }
    };
}

// The fault slot is also kept by the mwm-experiment kernel, whose graphical
// session spawns it from the terminal. Production (no test-init, no
// portability, no mwm-experiment) leaves it reserved and empty.
#[cfg(any(feature = "test-init", absd_portability, feature = "mwm-experiment"))]
macro_rules! fault_program {
    () => {
        EmbeddedProgram {
            name: "fault",
            bytes: include_bytes!(env!("ABSD_USER_FAULT_ELF")),
        }
    };
}
#[cfg(not(any(feature = "test-init", absd_portability, feature = "mwm-experiment")))]
macro_rules! fault_program {
    () => {
        EmbeddedProgram {
            name: "reserved",
            bytes: &[],
        }
    };
}

pub static PROGRAMS: [EmbeddedProgram; 47] = [
    EmbeddedProgram {
        name: "init",
        bytes: include_bytes!(env!("ABSD_USER_INIT_ELF")),
    },
    portability_program!("hello-a", "ABSD_USER_HELLO_A_ELF"),
    EmbeddedProgram {
        name: "hello-b",
        bytes: include_bytes!(env!("ABSD_USER_HELLO_B_ELF")),
    },
    EmbeddedProgram {
        name: "exit7",
        bytes: include_bytes!(env!("ABSD_USER_EXIT7_ELF")),
    },
    fault_program!(),
    suite_program!("fpu", "ABSD_USER_FPU_ELF"),
    EmbeddedProgram {
        name: "trap",
        bytes: include_bytes!(env!("ABSD_USER_TRAP_ELF")),
    },
    suite_program!("privileged", "ABSD_USER_PRIVILEGED_ELF"),
    suite_program!("heap", "ABSD_USER_HEAP_ELF"),
    suite_program!("unmapped", "ABSD_USER_UNMAPPED_ELF"),
    suite_program!("overflow", "ABSD_USER_OVERFLOW_ELF"),
    suite_program!("cell", "ABSD_USER_CELL_ELF"),
    suite_program!("shared", "ABSD_USER_SHARED_ELF"),
    suite_program!("readonly", "ABSD_USER_READONLY_ELF"),
    suite_program!("watcher", "ABSD_USER_WATCHER_ELF"),
    suite_program!("piper", "ABSD_USER_PIPER_ELF"),
    EmbeddedProgram {
        name: "sleeper",
        bytes: include_bytes!(env!("ABSD_USER_SLEEPER_ELF")),
    },
    EmbeddedProgram {
        name: "shell",
        bytes: include_bytes!(env!("ABSD_USER_SHELL_ELF")),
    },
    EmbeddedProgram {
        #[cfg(feature = "test-init")]
        name: "fuzz",
        #[cfg(not(feature = "test-init"))]
        name: "reserved",
        #[cfg(feature = "test-init")]
        bytes: include_bytes!(env!("ABSD_USER_FUZZ_ELF")),
        #[cfg(not(feature = "test-init"))]
        bytes: &[],
    },
    suite_program!("multi-handle", "ABSD_USER_MULTI_HANDLE_ELF"),
    suite_program!("stack-grow", "ABSD_USER_STACK_GROW_ELF"),
    suite_program!("stack-jump", "ABSD_USER_STACK_JUMP_ELF"),
    suite_program!("orphaner", "ABSD_USER_ORPHANER_ELF"),
    suite_program!("supervised-worker", "ABSD_USER_SUPERVISED_WORKER_ELF"),
    suite_program!("recovery-worker", "ABSD_USER_RECOVERY_WORKER_ELF"),
    suite_program!("service-client", "ABSD_USER_SERVICE_CLIENT_ELF"),
    suite_program!(
        "client-service-worker",
        "ABSD_USER_CLIENT_SERVICE_WORKER_ELF"
    ),
    suite_program!("alloc-probe", "ABSD_USER_ALLOC_PROBE_ELF"),
    suite_program!("isolation", "ABSD_USER_ISOLATION_ELF"),
    suite_program!("input-stream", "ABSD_USER_INPUT_STREAM_ELF"),
    EmbeddedProgram {
        name: "external-workload",
        bytes: include_bytes!(env!("ABSD_USER_EXTERNAL_WORKLOAD_ELF")),
    },
    EmbeddedProgram {
        name: "block-probe",
        bytes: include_bytes!(env!("ABSD_USER_BLOCK_PROBE_ELF")),
    },
    EmbeddedProgram {
        name: "external-reader",
        bytes: include_bytes!(env!("ABSD_USER_EXTERNAL_READER_ELF")),
    },
    EmbeddedProgram {
        name: "owner-1",
        bytes: include_bytes!(env!("ABSD_USER_OWNER_1_ELF")),
    },
    EmbeddedProgram {
        name: "owner-2",
        bytes: include_bytes!(env!("ABSD_USER_OWNER_2_ELF")),
    },
    EmbeddedProgram {
        name: "owner-3",
        bytes: include_bytes!(env!("ABSD_USER_OWNER_3_ELF")),
    },
    EmbeddedProgram {
        name: "owner-4",
        bytes: include_bytes!(env!("ABSD_USER_OWNER_4_ELF")),
    },
    EmbeddedProgram {
        name: "nic-probe",
        bytes: include_bytes!(env!("ABSD_USER_NIC_PROBE_ELF")),
    },
    EmbeddedProgram {
        name: "file-server",
        bytes: include_bytes!(env!("ABSD_USER_FILE_SERVER_ELF")),
    },
    EmbeddedProgram {
        name: "machine-probe",
        bytes: include_bytes!(env!("ABSD_USER_MACHINE_PROBE_ELF")),
    },
    EmbeddedProgram {
        #[cfg(feature = "test-init")]
        name: "hostile-probe",
        #[cfg(not(feature = "test-init"))]
        name: "reserved",
        #[cfg(feature = "test-init")]
        bytes: include_bytes!(env!("ABSD_USER_HOSTILE_PROBE_ELF")),
        #[cfg(not(feature = "test-init"))]
        bytes: &[],
    },
    EmbeddedProgram {
        #[cfg(feature = "test-init")]
        name: "rt-probe",
        #[cfg(not(feature = "test-init"))]
        name: "reserved",
        #[cfg(feature = "test-init")]
        bytes: include_bytes!(env!("ABSD_USER_RT_PROBE_ELF")),
        #[cfg(not(feature = "test-init"))]
        bytes: &[],
    },
    EmbeddedProgram {
        #[cfg(feature = "test-init")]
        name: "fpu-mxcsr",
        #[cfg(not(feature = "test-init"))]
        name: "reserved",
        #[cfg(feature = "test-init")]
        bytes: include_bytes!(env!("ABSD_USER_FPU_MXCSR_ELF")),
        #[cfg(not(feature = "test-init"))]
        bytes: &[],
    },
    EmbeddedProgram {
        name: "smp-user",
        bytes: include_bytes!(env!("ABSD_USER_SMP_USER_ELF")),
    },
    EmbeddedProgram {
        name: "logd",
        bytes: include_bytes!(env!("ABSD_USER_LOGD_ELF")),
    },
    EmbeddedProgram {
        name: "maintenance-inspector",
        bytes: include_bytes!(env!("ABSD_USER_MAINTENANCE_INSPECTOR_ELF")),
    },
    #[cfg(absd_transport)]
    EmbeddedProgram {
        name: "ssh-transport",
        bytes: include_bytes!(env!("ABSD_USER_SSH_TRANSPORT_ELF")),
    },
    #[cfg(not(absd_transport))]
    EmbeddedProgram {
        name: "reserved",
        bytes: &[],
    },
];

/// The embedded image for a catalog number, or `None` for an out-of-range
/// number and for an empty (reserved) slot: both are an unknown program to
/// spawn, decided before any ELF loading. A non-empty malformed image is not
/// filtered here; the loader refuses it as a bad image. The catalog is
/// a single `static`, so every embedded image has exactly one copy.
pub fn lookup(index: usize) -> Option<&'static EmbeddedProgram> {
    PROGRAMS
        .get(index)
        .filter(|program| !program.bytes.is_empty())
}

/// Whether a catalog entry expects the ordered handle-vector entry ABI.
/// Keeping this next to the catalog prevents either spawn syscall from
/// launching a program with incompatible meanings for RSI and RDX.
pub const fn uses_multi_start(index: usize) -> bool {
    index == absd_abi::program::MULTI_HANDLE as usize
        || index == absd_abi::program::SERVICE_CLIENT as usize
        || index == absd_abi::program::CLIENT_SERVICE_WORKER as usize
        || index == absd_abi::program::INPUT_STREAM as usize
        || index == absd_abi::program::EXTERNAL_WORKLOAD as usize
        || index == absd_abi::program::BLOCK_PROBE as usize
        || index == absd_abi::program::EXTERNAL_READER as usize
        || index == absd_abi::program::FILE_SERVER as usize
        || index == absd_abi::program::SSH_TRANSPORT as usize
        || index == absd_abi::program::LOGD as usize
        // The platform's std programs (file server, logd, the maintenance
        // inspector) start from the ordered handle vector; init spawns the
        // inspector with spawn_many_copy (bob, 2026-11-09: left out here, the
        // spawn was refused as BadImage and no inspection ran).
        || index == absd_abi::program::MAINTENANCE_INSPECTOR as usize
        || (index >= absd_abi::program::OWNER_1 as usize
            && index <= absd_abi::program::OWNER_4 as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Slots whose images exist only in the test-init catalog (#188 slice 4
    /// and the earlier extractions), in ABI order. hello-a and fault are also
    /// kept by the portability profile.
    const SUITE_ONLY: [u64; 27] = [
        absd_abi::program::HELLO_A,
        absd_abi::program::FAULT,
        absd_abi::program::FPU,
        absd_abi::program::PRIVILEGED,
        absd_abi::program::HEAP,
        absd_abi::program::UNMAPPED,
        absd_abi::program::OVERFLOW,
        absd_abi::program::CELL,
        absd_abi::program::SHARED,
        absd_abi::program::READONLY,
        absd_abi::program::WATCHER,
        absd_abi::program::PIPER,
        absd_abi::program::FUZZ,
        absd_abi::program::MULTI_HANDLE,
        absd_abi::program::STACK_GROW,
        absd_abi::program::STACK_JUMP,
        absd_abi::program::ORPHANER,
        absd_abi::program::SUPERVISED_WORKER,
        absd_abi::program::RECOVERY_WORKER,
        absd_abi::program::SERVICE_CLIENT,
        absd_abi::program::CLIENT_SERVICE_WORKER,
        absd_abi::program::ALLOC_PROBE,
        absd_abi::program::ISOLATION,
        absd_abi::program::INPUT_STREAM,
        absd_abi::program::HOSTILE_PROBE,
        absd_abi::program::RT_PROBE,
        absd_abi::program::FPU_MXCSR,
    ];

    fn unavailable(index: usize) -> bool {
        if index == absd_abi::program::SSH_TRANSPORT as usize {
            return !cfg!(absd_transport);
        }
        if cfg!(feature = "test-init") || !SUITE_ONLY.contains(&(index as u64)) {
            return false;
        }
        let portable = cfg!(absd_portability)
            && matches!(
                index as u64,
                absd_abi::program::HELLO_A | absd_abi::program::FAULT
            );
        let session = cfg!(feature = "mwm-experiment") && index as u64 == absd_abi::program::FAULT;
        !(portable || session)
    }

    #[test]
    fn production_catalog_keeps_four_demonstrations_and_the_consumers() {
        let kept = [
            "init",
            "hello-b",
            "exit7",
            "trap",
            "sleeper",
            "shell",
            "external-workload",
            "block-probe",
            "external-reader",
            "owner-1",
            "owner-2",
            "owner-3",
            "owner-4",
            "nic-probe",
            "file-server",
            "machine-probe",
            "smp-user",
            "logd",
            "maintenance-inspector",
        ];
        for (index, program) in PROGRAMS.iter().enumerate() {
            assert_eq!(program.bytes.is_empty(), unavailable(index), "{index}");
            let expected = if !unavailable(index)
                && (cfg!(feature = "test-init")
                    || index == absd_abi::program::SSH_TRANSPORT as usize)
            {
                absd_abi::program::NAMES[index]
            } else if unavailable(index) {
                "reserved"
            } else {
                // Present in the ordinary catalog: a consumer, a demonstration
                // or (portability profile only) hello-a and fault.
                assert!(
                    kept.contains(&program.name)
                        || (cfg!(absd_portability) && matches!(program.name, "hello-a" | "fault"))
                        || (cfg!(feature = "mwm-experiment") && program.name == "fault"),
                    "{} is not a production consumer or kept demonstration",
                    program.name
                );
                program.name
            };
            assert_eq!(program.name, expected);
        }
        if !cfg!(feature = "test-init") {
            for name in kept {
                assert!(
                    PROGRAMS
                        .iter()
                        .any(|program| program.name == name && !program.bytes.is_empty()),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn empty_and_out_of_range_slots_are_unknown_programs() {
        assert!(lookup(PROGRAMS.len()).is_none());
        assert!(lookup(usize::MAX).is_none());
        for (index, program) in PROGRAMS.iter().enumerate() {
            // Reserved slots 18, 40-42 and every removed suite program are
            // refused as unknown; every embedded image is found.
            assert_eq!(lookup(index).is_none(), unavailable(index), "{index}");
            if let Some(found) = lookup(index) {
                assert_eq!(found.name, program.name);
            }
        }
        for index in [
            absd_abi::program::FUZZ,
            absd_abi::program::HOSTILE_PROBE,
            absd_abi::program::RT_PROBE,
            absd_abi::program::FPU_MXCSR,
        ] {
            assert_eq!(
                lookup(index as usize).is_none(),
                !cfg!(feature = "test-init")
            );
        }
        assert!(lookup(absd_abi::program::HELLO_B as usize).is_some());
    }

    #[test]
    fn extracted_catalog_availability_preserves_all_ids() {
        assert_eq!(PROGRAMS.len(), 47);
        assert!(uses_multi_start(46));
        assert_eq!(lookup(46).is_some(), cfg!(absd_transport));
        assert_eq!(
            [
                absd_abi::program::FUZZ as usize,
                absd_abi::program::HOSTILE_PROBE as usize,
                absd_abi::program::RT_PROBE as usize,
                absd_abi::program::FPU_MXCSR as usize,
            ],
            [18, 40, 41, 42]
        );
        for (index, name) in [
            (18, "fuzz"),
            (40, "hostile-probe"),
            (41, "rt-probe"),
            (42, "fpu-mxcsr"),
        ] {
            let program = &PROGRAMS[index];
            if cfg!(feature = "test-init") {
                assert_eq!(program.name, name);
                assert!(!program.bytes.is_empty());
            } else {
                assert_eq!(program.name, "reserved");
                assert!(program.bytes.is_empty());
            }
        }
        assert_eq!(
            PROGRAMS[absd_abi::program::FPU_MXCSR as usize + 1].name,
            "smp-user"
        );
        assert_eq!(
            PROGRAMS[absd_abi::program::FPU_MXCSR as usize + 2].name,
            "logd"
        );
    }
    #[test]
    fn every_user_program_is_an_elf64_image() {
        for (index, program) in PROGRAMS.iter().enumerate() {
            if unavailable(index) {
                assert!(program.bytes.is_empty());
                continue;
            }
            assert_eq!(&program.bytes[..5], b"\x7fELF\x02", "{}", program.name);
        }
    }
    #[test]
    fn fault_slot_follows_the_build_profile() {
        assert_eq!(absd_abi::program::FAULT, 4);
        let embedded = cfg!(feature = "test-init")
            || cfg!(absd_portability)
            || cfg!(feature = "mwm-experiment");
        let program = &PROGRAMS[absd_abi::program::FAULT as usize];
        assert_eq!(program.bytes.is_empty(), !embedded);
        assert_eq!(program.name, if embedded { "fault" } else { "reserved" });
        assert_eq!(
            lookup(absd_abi::program::FAULT as usize).is_some(),
            embedded
        );
    }
    #[test]
    fn catalog_order_matches_the_shared_abi() {
        let names: [&str; PROGRAMS.len()] = core::array::from_fn(|index| PROGRAMS[index].name);
        let mut expected = absd_abi::program::NAMES;
        for (index, name) in expected.iter_mut().enumerate() {
            if unavailable(index) {
                *name = "reserved";
            }
        }
        assert_eq!(names, expected);
        assert_eq!(PROGRAMS[absd_abi::program::INIT as usize].name, "init");
        assert!(!uses_multi_start(absd_abi::program::INIT as usize));
        assert!(uses_multi_start(absd_abi::program::MULTI_HANDLE as usize));
        assert!(!uses_multi_start(
            absd_abi::program::RECOVERY_WORKER as usize
        ));
        assert!(uses_multi_start(absd_abi::program::SERVICE_CLIENT as usize));
        assert!(uses_multi_start(
            absd_abi::program::CLIENT_SERVICE_WORKER as usize
        ));
        assert!(uses_multi_start(absd_abi::program::INPUT_STREAM as usize));
        assert!(uses_multi_start(
            absd_abi::program::EXTERNAL_WORKLOAD as usize
        ));
        assert!(uses_multi_start(absd_abi::program::BLOCK_PROBE as usize));
        assert!(uses_multi_start(
            absd_abi::program::EXTERNAL_READER as usize
        ));
        assert!(uses_multi_start(absd_abi::program::FILE_SERVER as usize));
        assert!(uses_multi_start(absd_abi::program::LOGD as usize));
        assert!(uses_multi_start(
            absd_abi::program::MAINTENANCE_INSPECTOR as usize
        ));
        for index in absd_abi::program::FUZZ_LEGACY_PROGRAMS {
            assert!(!uses_multi_start(index as usize));
        }
    }
}
