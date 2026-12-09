use crate::runtime_memory_protocol as protocol;

#[test]
fn runtime_launch_prefix_follows_the_compiled_feature() {
    let enabled = cfg!(feature = "runtime-memory-smp");
    assert_eq!(
        protocol::runtime_launch_requested(b"runtime-smp-1\n"),
        enabled
    );
    assert_eq!(protocol::runtime_launch_requested(b"runtime-smp-"), enabled);
    assert!(!protocol::runtime_launch_requested(b"exec-memory\n"));
    assert!(!protocol::runtime_launch_requested(b" runtime-smp-1\n"));
}

#[test]
fn ordinary_external_spawn_descriptors_are_unchanged() {
    let init = include_str!("../user/src/bin/init.rs");
    assert!(init.contains("copies[0] = SpawnHandleCopy::new(input_reader, RIGHT_READ);"));
    assert!(init.contains("copies[1..1 + extra.len()].copy_from_slice(extra);"));
    assert!(init.contains(
        "copies[1 + extra.len()] = SpawnHandleCopy::console(output_writer, RIGHT_WRITE);"
    ));
    assert!(init.contains("if execute_memory {"));
    assert!(init.contains("copies[count] = SpawnHandleCopy::execute_memory();"));
}

#[test]
fn init_runtime_launch_selection_is_feature_gated() {
    let init = include_str!("../user/src/bin/init.rs");
    assert!(init.contains("runtime_launch_requested(input_bytes)"));
}

#[test]
fn embedded_init_receives_the_runtime_feature() {
    let build = include_str!("../build.rs");
    assert!(build.contains("\"ABSD_USER_RUNTIME_MEMORY_SMP\""));
    assert!(build.contains(
        "executable_memory && env::var_os(\"CARGO_FEATURE_RUNTIME_MEMORY_SMP\").is_some()",
    ));
    assert!(build.contains("if runtime_memory { \"1\" } else { \"0\" }"));
    assert!(build.contains("runtime-memory kernel embedded init without runtime launch selection"));
}
