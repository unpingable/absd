use absd_abi::program;

#[derive(Clone, Copy)]
pub struct EmbeddedProgram {
    pub name: &'static str,
    pub bytes: &'static [u8],
}
pub const PROGRAMS: [EmbeddedProgram; program::NAMES.len()] = {
    let mut p = [EmbeddedProgram {
        name: "unported",
        bytes: &[],
    }; program::NAMES.len()];
    macro_rules! embed {
        ($id:ident, $path:literal) => {
            p[program::$id as usize] = EmbeddedProgram {
                name: program::NAMES[program::$id as usize],
                bytes: include_bytes!(env!($path)),
            }
        };
    }
    embed!(INIT, "ABSD_ARM_INIT_ELF");
    embed!(EXIT7, "ABSD_ARM_EXIT7_ELF");
    #[cfg(feature = "arm64-shell")]
    {
        embed!(SHELL, "ABSD_ARM_SHELL_ELF");
        embed!(HELLO_B, "ABSD_ARM_HELLO_B_ELF");
        embed!(SLEEPER, "ABSD_ARM_SLEEPER_ELF");
        embed!(TRAP, "ABSD_ARM_TRAP_ELF");
    }
    #[cfg(not(feature = "arm64-shell"))]
    {
        // The portability workload spawns its own ELF as a worker.
        embed!(HELLO_A, "ABSD_ARM_INIT_ELF");
        embed!(FAULT, "ABSD_ARM_FAULT_ELF");
    }
    p
};

/// An out-of-range number or an unported (empty) slot is an unknown program.
pub fn lookup(index: usize) -> Option<&'static EmbeddedProgram> {
    PROGRAMS
        .get(index)
        .filter(|program| !program.bytes.is_empty())
}

pub fn uses_multi_start(_: usize) -> bool {
    false
}
