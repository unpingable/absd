#[path = "src/process_profile.rs"]
mod process_profile;

use process_profile::{LaunchProfile, append_process_rights, negotiate};

#[test]
fn only_canonical_runtime_paths_select_the_profile() {
    for path in ["/runtime/jit", "/runtime/language/python"] {
        assert!(LaunchProfile::for_path(path.as_bytes()).executable_memory, "{path}");
    }
    for path in ["/runtime", "/runtime/", "/runtime//jit", "/bin/jit", "runtime/jit", "/other/jit"] {
        assert!(!LaunchProfile::for_path(path.as_bytes()).executable_memory, "{path}");
    }
}

#[test]
fn process_rights_are_not_a_handle_or_console_and_extend_only_the_wire_vector() {
    let mut copies = vec![[7, 4, 0], [8, 2, 1]];
    append_process_rights(&mut copies, LaunchProfile::NONE);
    assert_eq!(copies, [[7, 4, 0], [8, 2, 1]]);
    append_process_rights(&mut copies, LaunchProfile::EXECUTE_MEMORY);
    assert_eq!(copies.len(), 3);
    assert_eq!(copies[..2], [[7, 4, 0], [8, 2, 1]]);
    assert_eq!(copies[2], [0, LaunchProfile::EXECUTE_MEMORY.rights(), 2]);
}

#[test]
fn construct_execute_memory_flag_matches_registry_allocation() {
    assert_eq!(process_profile::SPAWN_CONSTRUCT_EXECUTE_MEMORY, 1 << 44);
    assert_eq!(process_profile::SPAWN_CONSTRUCT_EXECUTE_MEMORY & (1 << 43), 0);
}

#[test]
fn old_kernels_cannot_silently_drop_a_runtime_profile_grant() {
    assert_eq!(process_profile::PROBE, 0x4558_4543);
    assert_eq!(process_profile::construction_flags(0), 0);
    assert_eq!(
        process_profile::construction_flags(1 << 9),
        process_profile::SPAWN_CONSTRUCT_EXECUTE_MEMORY
    );
    assert_eq!(negotiate(LaunchProfile::NONE, || panic!("ordinary launch probed")), Ok(0));
    assert_eq!(negotiate(LaunchProfile::EXECUTE_MEMORY, || -38), Err(-38));
    assert_eq!(negotiate(LaunchProfile::EXECUTE_MEMORY, || 0x4558_4543_0001), Ok(1 << 9));
    assert_eq!(negotiate(LaunchProfile::EXECUTE_MEMORY, || 0), Err(-38));
}
