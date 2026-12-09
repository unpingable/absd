mod build_identity;
// The embedded S1 consumer is x86; ARM returns before reading these images.
mod arch {
    pub const ELF_MACHINE: u16 = 62;
}
#[allow(dead_code)]
#[path = "src/elf.rs"]
mod elf;
#[allow(dead_code)]
#[path = "src/frame_geometry.rs"]
mod frame_geometry;
#[allow(dead_code)]
#[path = "abi/src/layout.rs"]
mod layout;
#[allow(dead_code)]
#[path = "src/regions.rs"]
mod regions;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// Programs built only into the test-init catalog (#188 slice 4 and the
/// earlier extractions). Their production catalog slots stay, empty.
const SUITE_ONLY: [&str; 25] = [
    "fpu_mxcsr",
    "rt_probe",
    "hostile_probe",
    "fuzz",
    "fpu",
    "privileged",
    "heap",
    "unmapped",
    "overflow",
    "cell",
    "shared",
    "readonly",
    "watcher",
    "piper",
    "multi_handle",
    "stack_grow",
    "stack_jump",
    "orphaner",
    "supervised_worker",
    "recovery_worker",
    "service_client",
    "client_service_worker",
    "alloc_probe",
    "isolation",
    "input_stream",
];
/// Kept only when the portability profile supplies its image.
const PORTABILITY_KEPT: [&str; 2] = ["hello_a", "fault"];

fn main() {
    // Host-only record check. Execute the same parser and derivation as
    // external-build, without constructing images. Freshness against the
    // measured build is judged by the landing gate, not here.
    // Cargo invokes build scripts without arguments, so this cannot make an
    // ordinary Cargo build skip its image or construction-charge checks.
    if env::args().nth(1).as_deref() == Some("--check-served-init-headroom") {
        assert_eq!(
            env::args().count(),
            2,
            "unexpected headroom-check arguments"
        );
        let entries = served_init_headroom_entries();
        let names: Vec<_> = entries.keys().map(|mode| fsd_profile_name(mode)).collect();
        println!("INIT HEADROOM RECORD OK: entries {}", names.join(", "));
        return;
    }
    // Host-only bound check: the external-build construction-charge check for
    // one init ELF, in the mode ABSD_FSD_ACCOUNTED selects exactly as below.
    if env::args().nth(1).as_deref() == Some("--check-served-init-bound") {
        let args: Vec<_> = env::args().collect();
        assert_eq!(args.len(), 3, "usage: --check-served-init-bound INIT_ELF");
        let mode = fsd_accounted_mode();
        let h = served_init_headroom(&mode);
        let bytes = fs::read(&args[2]).expect("read init ELF");
        let construction = check_init_construction(&h, &mode, &bytes);
        println!(
            "INIT CONSTRUCTION BOUND OK mode={mode} ({}) charge={construction} admitted_used={}",
            fsd_profile_name(&mode),
            h.admitted_used
        );
        return;
    }
    println!("cargo:rerun-if-env-changed=ABSD_FSD_ACCOUNTED");
    let accounted_profile = fsd_accounted_mode();
    if env::var_os("CARGO_FEATURE_TEST_INIT").is_some() {
        assert_eq!(
            env::var("CARGO_CFG_TARGET_ARCH").as_deref(),
            Ok("x86_64"),
            "test-init requires x86_64"
        );
    }
    // Cargo always sets the manifest directory; a bare rustc build of this
    // script (scripts/test-init-build-profile.py) has none and records no identity.
    if let Ok(dir) = env::var("CARGO_MANIFEST_DIR") {
        build_identity::emit(std::path::Path::new(&dir));
    }
    println!("cargo:rerun-if-env-changed=ABSD_LOCAL_CONSOLE");
    if let Ok(value) = env::var("ABSD_LOCAL_CONSOLE") {
        assert!(
            value == "0" || value == "1",
            "ABSD_LOCAL_CONSOLE must be 0 or 1"
        );
    }
    for cfg in [
        "absd_mutant_low_root_shares_kernel",
        "absd_mutant_identity_data_executable",
        "absd_mutant_identity_cache_bit",
        "absd_mutant_syscall_mask_keeps_ac",
        "absd_mutant_wait_skip_recheck",
        "absd_mutant_xhci_credit_no_rearm_bypass",
        "absd_mutant_xhci_credit_no_final_rescan",
        "absd_mutant_xhci_credit_stale_baseline",
        "absd_mutant_xhci_credit_keep_generation",
        "absd_mutant_xhci_credit_excuse_unproven",
        "absd_mutant_xhci_credit_ready_unproven",
        "absd_mutant_xhci_credit_streak_refusal",
        "absd_mutant_xhci_credit_ack_after_erdp",
        "absd_mutant_xhci_layout_overlap_unchecked",
        "absd_mutant_xhci_walk_reserved_unchecked",
        "absd_mutant_wait_no_eof",
        "absd_mutant_wait_ignore_revocation",
        "absd_mutant_wait_ignore_timeout",
        "absd_mutant_frame_authority",
        "absd_mutant_trace_pid_edges",
        "absd_mutant_trace_pid_query",
        "absd_mutant_trace_keep_edges",
        "absd_mutant_trace_reclose",
        "absd_mutant_trace_reissue_incarnation",
        "absd_mutant_trace_physical_order",
        "absd_mutant_trace_skip_evicted",
        "absd_mutant_trace_wrap_sequence",
        "absd_mutant_trace_refuse_closures",
        "absd_mutant_trace_page_ignored",
        "absd_mutant_trace_page_newest_first",
        "absd_mutant_trace_page_unbounded",
        "absd_mutant_trace_page_summary",
        "absd_mutant_trace_default_capacity",
        "absd_mutant_trace_ended_undrained",
        "absd_mutant_trace_ended_never",
        "absd_mutant_trace_floor_at_query",
        "absd_mutant_trace_floor_unset",
        "absd_mutant_trace_floor_after_exhaustion",
        "absd_mutant_trace_index_keep_evicted",
        "absd_mutant_trace_index_evict_any",
        "absd_mutant_trace_index_keep_older",
        "absd_mutant_trace_index_no_shift",
        "absd_mutant_trace_index_any_incarnation",
        "absd_mutant_trace_index_skip_revocations",
        "absd_mutant_trace_index_ignore_full",
        "absd_mutant_trace_index_silent_degrade",
        "absd_mutant_cell_duplicate_widen",
        "absd_mutant_handle_ignore_tag",
        "absd_mutant_cell_skip_release",
        "absd_mutant_denied_cell_effect",
        "absd_mutant_ivrs_skip_checksum",
        "absd_mutant_ivrs_accept_ivmd",
        "absd_mutant_ivrs_unpaired",
        "absd_mutant_ivrs_alias_overlap",
        "absd_mutant_ivrs_strict_overlap",
        "absd_mutant_ivrs_alias_target",
        "absd_mutant_ivrs_second_unit",
        "absd_mutant_dma_enforced_arms",
        "absd_mutant_dma_witness_ignored",
        "absd_mutant_amdvi_irq_forward",
        "absd_mutant_amdvi_irq_pass_bits",
        "absd_mutant_amdvi_irq_no_invalidate",
        "absd_mutant_amdvi_irq_revoke_no_invalidate",
        "absd_mutant_amdvi_tail_unchecked",
        "absd_mutant_amdvi_tail_record_kept",
        "absd_mutant_amdvi_tail_health_kept",
        "absd_mutant_dma_inherited_overflow_ignored",
        "absd_mutant_pci_raw_bme",
        "absd_mutant_amdvi_overlap_unchecked",
        "absd_mutant_dma_registry_ignored",
        "absd_mutant_amdvi_domain_constant",
        "absd_mutant_amdvi_shared_irtable",
        "absd_mutant_amdvi_shared_root",
        "absd_mutant_amdvi_msix_unmasked",
        "absd_mutant_dma_release_ignored",
        "absd_mutant_contain_conflict_ignored",
        "absd_mutant_rtl8125_exhaustion_ignored",
        "absd_mutant_rtl8125_stall_unbounded",
        "absd_mutant_contain_overflow_unnoted",
        "absd_mutant_operator_last_fault_only",
        "absd_mutant_rtl8125_no_rx_grant",
        "absd_mutant_contain_extra_page",
        "absd_mutant_contain_skip_bme_clear",
        "absd_mutant_operator_overflow_ignored",
        "absd_mutant_operator_target_fault_ignored",
        "absd_mutant_check_retired_passes",
        "absd_mutant_check_ignores_submission",
        "absd_mutant_contain_grant_before_clear",
        "absd_mutant_refusal_clears_display_path",
        "absd_mutant_contain_gate_open",
        "absd_mutant_contain_latch_ignored",
        "absd_mutant_contain_owner_ignored",
        "absd_mutant_contain_reregister",
        "absd_mutant_mcfg_unreadable_absent",
        "absd_mutant_scope_sibling_any",
        "absd_mutant_ahci_write_uncontained",
        "absd_mutant_scope_path_ignored",
        "absd_mutant_scope_peers_ignored",
        "absd_mutant_scope_ats_ignored",
        "absd_mutant_scope_fixture_any",
        "absd_mutant_ivrs_any_capability",
        "absd_mutant_ivrs_ignore_reserved",
        "absd_mutant_ivrs_skip_constraints",
        "absd_mutant_ivrs_broad_alias",
        "absd_mutant_ivrs_plain_overlap",
        "absd_mutant_amdvi_claim_disabled",
        "absd_mutant_ivrs_hats_used_only",
        "absd_mutant_ivrs_silent_alias",
        "absd_mutant_amdvi_quirk_any",
        "absd_mutant_amdvi_ignore_tolerated",
        "absd_mutant_amdvi_ignore_closure",
        "absd_mutant_amdvi_quirk_ppr",
        "absd_mutant_amdvi_quirk_ncounter",
        "absd_mutant_amdvi_quirk_banks",
        "absd_mutant_amdvi_quirk_reserved_count",
        "absd_mutant_amdvi_quirk_ppr_bits",
        "absd_mutant_amdvi_tolerated_selected_target",
        "absd_mutant_amdvi_counter_read",
        "absd_mutant_amdvi_efr_unsupported",
        "absd_mutant_amdvi_skip_wait",
        "absd_mutant_amdvi_invalidate_target_only",
        "absd_mutant_amdvi_blocked_passthrough_form",
        "absd_mutant_amdvi_grant_first",
        "absd_mutant_amdvi_priority_late",
        "absd_inject_setup_unit_error",
        "absd_mutant_amdvi_regrant_retained",
        "absd_mutant_amdvi_settles",
        "absd_mutant_amdvi_contained_unchecked",
        "absd_mutant_amdvi_overflow_forgotten",
        "absd_mutant_amdvi_failed_admits",
        "absd_mutant_amdvi_ignore_unit_errors",
        "absd_mutant_amdvi_ignore_table_errors",
    ] {
        println!("cargo:rustc-check-cfg=cfg({cfg})");
    }
    println!("cargo:rustc-check-cfg=cfg(absd_portability)");
    println!("cargo:rustc-check-cfg=cfg(absd_mutant_no_rights_check)");
    for mutant in [
        "exit_by_creator",
        "revoke_by_object",
        "protect_any",
        "copy_shared",
        "no_bsp_pin",
        "grant_unchecked",
        "any_cpu",
        "fixed_unbounded",
        "smp_boot",
    ] {
        println!("cargo:rustc-check-cfg=cfg(absd_mutant_memobj_{mutant})");
    }
    for mutant in [
        "stale_ack",
        "duplicate_ack",
        "drop_ack_wait",
        "skip_return_fence",
        "free_before_discharge",
    ] {
        println!("cargo:rustc-check-cfg=cfg(absd_mutant_runtime_{mutant})");
    }
    for mutant in [
        "image_requires_grant",
        "no_authority",
        "no_preflight",
        "no_fence",
        "no_isync",
        "alias",
        "seal_leaves_writer",
        "read_only_writable",
        "skip_none",
    ] {
        println!("cargo:rustc-check-cfg=cfg(absd_mutant_exec_{mutant})");
    }
    println!("cargo:rustc-check-cfg=cfg(absd_mutant_free_any_owner)");
    println!("cargo:rustc-check-cfg=cfg(absd_mutant_ignore_writable)");
    println!("cargo:rustc-check-cfg=cfg(absd_mutant_exec_rights)");
    println!("cargo:rustc-check-cfg=cfg(absd_mutant_exec_late_refusal)");
    println!("cargo:rustc-check-cfg=cfg(absd_mutant_exec_shared)");
    println!("cargo:rustc-check-cfg=cfg(absd_mutant_exec_rwx)");
    println!("cargo:rustc-check-cfg=cfg(absd_mutant_exec_skip_fence)");
    println!("cargo:rustc-check-cfg=cfg(absd_mutant_skip_fpu_restore)");
    println!("cargo:rustc-check-cfg=cfg(absd_mutant_fresh_fpu_dirty)");
    println!("cargo:rustc-check-cfg=cfg(absd_host_fixture)");
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") {
        return;
    }
    println!("cargo:rerun-if-env-changed=ABSD_PORTABILITY_ELF");
    println!("cargo:rerun-if-env-changed=ABSD_EXTERNAL_USER_ELF");
    println!("cargo:rerun-if-env-changed=ABSD_PCM_PLAYBACK");
    println!("cargo:rerun-if-env-changed=ABSD_EXTERNAL_INPUT");
    println!("cargo:rerun-if-env-changed=ABSD_EXTERNAL_READER_ELF");
    println!("cargo:rerun-if-env-changed=ABSD_EXTERNAL_READER_INPUT");
    println!("cargo:rerun-if-env-changed=ABSD_BROKER_POLICY");
    println!("cargo:rerun-if-env-changed=ABSD_FILE_SERVER_ELF");
    println!("cargo:rerun-if-env-changed=ABSD_LOGD_ELF");
    println!("cargo:rerun-if-env-changed=ABSD_MAINTENANCE_INSPECTOR_ELF");
    println!("cargo:rerun-if-env-changed=ABSD_LOGD_FAULT");
    println!("cargo:rerun-if-env-changed=ABSD_FORMAT_IMPORT");
    println!("cargo:rerun-if-env-changed=ABSD_NET_WAIT_TICKS");
    println!("cargo:rerun-if-env-changed=ABSD_ENROLL_STREAM");
    println!("cargo:rerun-if-env-changed=ABSD_KERNEL_ROOT_REMAP_TO");
    for owner in 1..=4 {
        println!("cargo:rerun-if-env-changed=ABSD_OWNER_{owner}_ELF");
    }
    println!("cargo:rerun-if-changed=user");
    // The user programs link the ABI crate: layout or number changes there
    // must rebuild them too.
    println!("cargo:rerun-if-changed=abi");
    println!("cargo:rerun-if-changed=src/elf.rs");
    println!("cargo:rerun-if-changed=src/frame_geometry.rs");
    println!("cargo:rerun-if-changed=src/regions.rs");
    println!("cargo:rerun-if-changed=scripts/build-user.sh");
    println!("cargo:rerun-if-changed=scripts/check-init-profile.py");
    println!("cargo:rerun-if-changed=scripts/rust-source-map.sh");
    println!("cargo:rerun-if-changed=scripts/rust-build-flags.py");

    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let supplied = |name: &str| {
        env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .map(|path| {
                println!("cargo:rerun-if-changed={}", path.display());
                path.canonicalize()
                    .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
            })
    };
    // The native installer's payload is a Multiboot2 module
    // (`absd-install-payload`), never part of the kernel image.
    println!("cargo:rerun-if-env-changed=ABSD_INSTALLER_PAYLOAD");
    assert!(
        env::var_os("ABSD_INSTALLER_PAYLOAD").is_none_or(|value| value.is_empty()),
        "ABSD_INSTALLER_PAYLOAD is retired: pass the payload as the absd-install-payload module"
    );
    let portable = supplied("ABSD_PORTABILITY_ELF");
    let test_init = env::var_os("CARGO_FEATURE_TEST_INIT").is_some();
    assert!(
        !test_init || portable.is_none(),
        "test-init cannot use portability init override"
    );
    // The portability profile keeps the hello-a and fault catalog slots.
    if portable.is_some() {
        println!("cargo:rustc-cfg=absd_portability");
    }
    let external_user = supplied("ABSD_EXTERNAL_USER_ELF");
    if let Some(path) = &external_user {
        let bytes = fs::read(path).expect("read external userspace ELF");
        assert!(
            bytes.starts_with(b"\x7fELF\x02"),
            "external user image is not ELF64"
        );
    }
    let external_reader = supplied("ABSD_EXTERNAL_READER_ELF");
    if let Some(path) = &external_reader {
        let bytes = fs::read(path).expect("read external reader ELF");
        assert!(
            bytes.starts_with(b"\x7fELF\x02"),
            "external reader image is not ELF64"
        );
    }
    let logd_fault = env::var("ABSD_LOGD_FAULT").unwrap_or_else(|_| "0".into());
    assert!(
        ["0", "1"].contains(&logd_fault.as_str()),
        "ABSD_LOGD_FAULT must be 0 or 1"
    );
    let logd = supplied("ABSD_LOGD_ELF");
    if let Some(path) = &logd {
        let bytes = fs::read(path).expect("read logd ELF");
        assert!(bytes.starts_with(b"\x7fELF\x02"), "logd image is not ELF64");
    }
    let maintenance_inspector = supplied("ABSD_MAINTENANCE_INSPECTOR_ELF");
    if let Some(path) = &maintenance_inspector {
        let bytes = fs::read(path).expect("read maintenance inspector ELF");
        assert!(
            bytes.starts_with(b"\x7fELF\x02"),
            "maintenance inspector image is not ELF64"
        );
    }
    let file_server = supplied("ABSD_FILE_SERVER_ELF");
    if let Some(path) = &file_server {
        let bytes = fs::read(path).expect("read file server ELF");
        assert!(
            bytes.starts_with(b"\x7fELF\x02"),
            "file server image is not ELF64"
        );
    }
    let reader_input = out.join("external-reader-input.bin");
    if let Some(path) = supplied("ABSD_EXTERNAL_READER_INPUT") {
        fs::copy(path, &reader_input).expect("copy external reader input");
    } else {
        fs::write(&reader_input, []).expect("create empty external reader input");
    }
    let owners: Vec<Option<PathBuf>> = (1..=4)
        .map(|owner| {
            let path = supplied(&format!("ABSD_OWNER_{owner}_ELF"));
            if let Some(path) = &path {
                let bytes = fs::read(path).expect("read owner ELF");
                assert!(
                    bytes.starts_with(b"\x7fELF\x02"),
                    "owner image is not ELF64"
                );
            }
            path
        })
        .collect();
    let policy = out.join("broker-policy.txt");
    if let Some(path) = supplied("ABSD_BROKER_POLICY") {
        fs::copy(path, &policy).expect("copy broker policy");
    } else {
        fs::write(&policy, []).expect("create empty broker policy");
    }
    let embedded_input = out.join("external-input.bin");
    if let Some(path) = supplied("ABSD_EXTERNAL_INPUT") {
        fs::copy(path, &embedded_input).expect("copy external input");
    } else {
        fs::write(&embedded_input, []).expect("create empty external input");
    }

    // The same guard as src/lib.rs, here because this script builds the
    // embedded programs before the kernel library compiles.
    assert!(
        env::var_os("CARGO_FEATURE_BUILDER_LARGE_ENVELOPE").is_none()
            || env::var_os("CARGO_FEATURE_FRAME_ADMISSION_V0").is_none(),
        "builder-large-envelope cannot be combined with served frame admission"
    );
    assert!(
        env::var_os("CARGO_FEATURE_BUILDER_CLASS_HEAP").is_none()
            || env::var_os("CARGO_FEATURE_FRAME_ADMISSION_V0").is_none(),
        "builder-class-heap cannot be combined with served frame admission"
    );
    let service_budget = |path: &Option<PathBuf>, fallback: usize| {
        if env::var_os("CARGO_FEATURE_FRAME_ADMISSION_V0").is_none() {
            return fallback;
        }
        path.as_ref().map_or(fallback, |path| {
            let bytes = fs::read(path).expect("read served image");
            let image = elf::parse(&bytes).expect("valid served ELF");
            frame_geometry::service_frames(&image).expect("served image fits frame geometry")
        })
    };
    let logd_frames = service_budget(&logd, 9333);
    let fsd_frames = service_budget(&file_server, 9333);
    let sshd_frames = service_budget(&external_user, 9434);
    // Init's commitment matters only to served admission; other builds keep
    // the accepted fallback, as the service budgets above do (the envelope's
    // layout bound would exceed the admission range it cannot use).
    let init_frames = if env::var_os("CARGO_FEATURE_FRAME_ADMISSION_V0").is_some() {
        frame_geometry::SERVED_INIT_FRAMES
    } else {
        16427
    };
    // E24 development profile: init admits measured headroom instead of the
    // fixed total. Only the e24-headroom feature reads the record; every other
    // build passes an empty value, whatever the environment says.
    // The record holds one entry per FSD mode; a build reads the entry for its
    // own mode and refuses when the record has none.
    let headroom = (env::var_os("CARGO_FEATURE_E24_HEADROOM").is_some())
        .then(|| served_init_headroom(&accounted_profile));
    let (init_headroom, init_headroom_record) = headroom.as_ref().map_or_else(
        || (String::new(), String::new()),
        |h| (h.headroom.to_string(), h.build_record.clone()),
    );
    // The boot minimum counts init's configured reservation: the fixed
    // total, or in the E24 development profile the measured ownership at
    // admission plus the headroom (a reservation, not an allocation).
    let init_commitment = headroom
        .as_ref()
        .map_or(init_frames, |h| (h.admitted_used + h.headroom) as usize);
    println!(
        "cargo:rustc-env=ABSD_SERVED_TOTAL_FRAMES={}",
        init_commitment + fsd_frames + sshd_frames + if logd.is_some() { logd_frames } else { 0 }
    );
    // Init's private PCM modes and grant follow the kernel feature, never an
    // environment setting alone: a grant request without the driver fails.
    let native_pcm = env::var_os("CARGO_FEATURE_NATIVE_PCM_EXPERIMENT").is_some();
    assert!(
        native_pcm || env::var_os("ABSD_PCM_PLAYBACK").is_none_or(|value| value.is_empty()),
        "ABSD_PCM_PLAYBACK needs the native-pcm-experiment kernel feature"
    );
    println!("cargo:rerun-if-env-changed=ABSD_USER_SUCCESSOR");
    println!("cargo:rerun-if-env-changed=ABSD_USER_SESSION");
    if env::var("ABSD_USER_SESSION").as_deref() == Ok("1")
        && env::var("ABSD_USER_SUCCESSOR").as_deref() != Ok("1")
    {
        panic!("ABSD_USER_SESSION requires ABSD_USER_SUCCESSOR=1");
    }
    let mwm = env::var_os("CARGO_FEATURE_MWM_EXPERIMENT").is_some();
    let executable_memory = env::var_os("CARGO_FEATURE_EXECUTABLE_MEMORY_EXPERIMENT").is_some();
    // The runtime launch fixture requests the execute-memory grant. A
    // data-only SMP build still supports memory objects without that fixture.
    let runtime_memory =
        executable_memory && env::var_os("CARGO_FEATURE_RUNTIME_MEMORY_SMP").is_some();
    let status = Command::new("sh")
        .arg("scripts/build-user.sh")
        .arg(&out)
        .env("ABSD_USER_TEST_INIT", if test_init { "1" } else { "0" })
        .env(
            "ABSD_USER_LINUX_L1",
            if env::var_os("CARGO_FEATURE_LINUX_L1").is_some() {
                "1"
            } else {
                "0"
            },
        )
        .env(
            "ABSD_USER_LINUX_L2",
            if env::var_os("CARGO_FEATURE_LINUX_L2").is_some() {
                "1"
            } else {
                "0"
            },
        )
        .env("ABSD_FSD_ACCOUNTED", &accounted_profile)
        .env(
            "ABSD_USER_PORTABILITY",
            if portable.is_some() { "1" } else { "0" },
        )
        .env(
            "ABSD_USER_FAULT_QUAL",
            if env::var_os("CARGO_FEATURE_FAULT_QUALIFICATION").is_some() {
                "1"
            } else {
                "0"
            },
        )
        .env("ABSD_USER_NATIVE_PCM", if native_pcm { "1" } else { "0" })
        .env("ABSD_USER_MWM", if mwm { "1" } else { "0" })
        .env(
            "ABSD_USER_EXECUTABLE_MEMORY",
            if executable_memory { "1" } else { "0" },
        )
        .env(
            "ABSD_USER_RUNTIME_MEMORY_SMP",
            if runtime_memory { "1" } else { "0" },
        )
        .env("ABSD_SERVED_INIT_FRAMES", init_frames.to_string())
        .env("ABSD_SERVED_INIT_HEADROOM", &init_headroom)
        .env("ABSD_SERVED_INIT_HEADROOM_RECORD", &init_headroom_record)
        .env("ABSD_SERVED_FSD_FRAMES", fsd_frames.to_string())
        .env("ABSD_SERVED_LOGD_FRAMES", logd_frames.to_string())
        .env("ABSD_SERVED_SSHD_FRAMES", sshd_frames.to_string())
        .env("ABSD_EXTERNAL_INPUT_EMBED", &embedded_input)
        .env("ABSD_EXTERNAL_READER_INPUT_EMBED", &reader_input)
        .env("ABSD_BROKER_POLICY_EMBED", &policy)
        .env("ABSD_LOGD_PRESENT", if logd.is_some() { "1" } else { "" })
        .env("ABSD_LOGD_FAULT", logd_fault)
        .env(
            "ABSD_FILE_SERVER_PRESENT",
            if file_server.is_some() { "1" } else { "" },
        )
        .env(
            "ABSD_EXTERNAL_READER_PRESENT",
            if external_reader.is_some() { "1" } else { "" },
        )
        .env(
            "ABSD_MAINTENANCE_INSPECTOR_PRESENT",
            if maintenance_inspector.is_some() {
                "1"
            } else {
                ""
            },
        )
        .status()
        .expect("launch userspace build");
    assert!(status.success(), "userspace build failed");
    if runtime_memory
        && fs::read(&embedded_input).is_ok_and(|input| input.starts_with(b"runtime-smp-"))
    {
        let init = fs::read(out.join("init.elf")).expect("read runtime-memory init.elf");
        let marker = b"runtime manager spawn";
        assert!(
            init.windows(marker.len()).any(|window| window == marker),
            "runtime-memory kernel embedded init without runtime launch selection"
        );
    }
    // Init cannot own less at admission than its construction charge: an
    // image whose charge exceeds the measured ownership makes the record stale
    // (the charge differs by build profile, so only the bound is checked).
    // The record measures served init, one entry per FSD mode, and each image
    // is checked against the entry for its own mode. An image without a file
    // server (an importer or other non-served durable step, whose init embeds
    // that step's input) cannot complete a served boot: init may admit
    // headroom under `served` but then refuses for the missing file server
    // before any service (init.rs), so the bound is checked exactly when the
    // image carries a file server.
    if let Some(h) = headroom.as_ref().filter(|_| file_server.is_some()) {
        let bytes = fs::read(out.join("init.elf")).expect("read init.elf");
        check_init_construction(h, &accounted_profile, &bytes);
    }

    for name in [
        "init",
        "hello_a",
        "hello_b",
        "exit7",
        "fault",
        "fpu",
        "trap",
        "privileged",
        "heap",
        "unmapped",
        "overflow",
        "cell",
        "shared",
        "readonly",
        "watcher",
        "piper",
        "sleeper",
        "shell",
        "fuzz",
        "multi_handle",
        "stack_grow",
        "stack_jump",
        "orphaner",
        "supervised_worker",
        "recovery_worker",
        "service_client",
        "client_service_worker",
        "alloc_probe",
        "isolation",
        "input_stream",
        "external_workload",
        "block_probe",
        "external_reader",
        "owner_1",
        "owner_2",
        "owner_3",
        "owner_4",
        "nic_probe",
        "file_server",
        "machine_probe",
        "hostile_probe",
        "rt_probe",
        "fpu_mxcsr",
        "smp_user",
        "logd",
        "maintenance_inspector",
    ] {
        if SUITE_ONLY.contains(&name) && !test_init {
            // Stable catalog slot, deliberately unavailable; no substitute ELF.
            continue;
        }
        // The mwm-experiment kernel's session also keeps the fault slot.
        let session_fault =
            name == "fault" && env::var_os("CARGO_FEATURE_MWM_EXPERIMENT").is_some();
        if PORTABILITY_KEPT.contains(&name) && !test_init && portable.is_none() && !session_fault {
            continue;
        }
        let path = if name == "init" && test_init {
            out.join("test_init.elf")
        } else if matches!(name, "init" | "hello_a")
            && let Some(path) = &portable
        {
            path.clone()
        } else if name == "external_workload" {
            external_user.as_ref().cloned().unwrap_or_else(|| {
                if env::var_os("CARGO_FEATURE_LINUX_L1").is_some() {
                    out.join("linux_l1.elf")
                } else {
                    out.join(format!("{name}.elf"))
                }
            })
        } else if name == "external_reader" {
            // Without a supplied reader the slot holds the default workload
            // image; init never runs it unless a reader was supplied.
            external_reader
                .as_ref()
                .cloned()
                .unwrap_or_else(|| out.join("external_workload.elf"))
        } else if name == "logd" {
            logd.as_ref()
                .cloned()
                .unwrap_or_else(|| out.join("external_workload.elf"))
        } else if name == "maintenance_inspector" {
            // Without a supplied inspector the slot holds the default
            // workload image; init never starts it unless one was supplied.
            maintenance_inspector
                .as_ref()
                .cloned()
                .unwrap_or_else(|| out.join("external_workload.elf"))
        } else if name == "file_server" {
            // Without a supplied server the slot holds the default workload
            // image; init refuses an `fsd` boot unless one was supplied.
            file_server
                .as_ref()
                .cloned()
                .unwrap_or_else(|| out.join("external_workload.elf"))
        } else if let Some(owner) = name.strip_prefix("owner_") {
            // Without supplied owners the slots hold the broker test child.
            let owner: usize = owner.parse().expect("owner number");
            owners[owner - 1]
                .clone()
                .unwrap_or_else(|| out.join("broker_child.elf"))
        } else {
            out.join(format!("{name}.elf"))
        };
        if name == "init" {
            let mut check = Command::new("python3");
            check
                .arg("scripts/check-init-profile.py")
                .arg(if test_init {
                    "test"
                } else if portable.is_some() {
                    "portability"
                } else {
                    "production"
                })
                .arg(&path);
            if test_init {
                check
                    .arg(out.join("fpu_mxcsr.elf"))
                    .arg(out.join("rt_probe.elf"))
                    .arg(out.join("hostile_probe.elf"))
                    .arg(out.join("fuzz.elf"));
            }
            assert!(
                check.status().expect("init profile checker").success(),
                "init profile refused"
            );
        }
        println!(
            "cargo:rustc-env=ABSD_USER_{}_ELF={}",
            name.to_ascii_uppercase(),
            path.display()
        );
    }
}

/// ABSD_FSD_ACCOUNTED for this build: "0" (legacy FSD profile, the default)
/// or "1" (accounted).
fn fsd_accounted_mode() -> String {
    let mode = env::var("ABSD_FSD_ACCOUNTED").unwrap_or_else(|_| "0".into());
    assert!(
        ["0", "1"].contains(&mode.as_str()),
        "ABSD_FSD_ACCOUNTED must be 0 or 1"
    );
    mode
}

/// The record's entry name for an ABSD_FSD_ACCOUNTED mode.
fn fsd_profile_name(mode: &str) -> &'static str {
    match mode {
        "0" => "legacy",
        "1" => "accounted",
        _ => panic!("ABSD_FSD_ACCOUNTED must be 0 or 1"),
    }
}

/// Refuses an init ELF whose construction charge exceeds the measured
/// ownership at admission in the entry for its own mode; returns the charge.
fn check_init_construction(h: &InitHeadroom, mode: &str, bytes: &[u8]) -> u64 {
    let image = elf::parse(bytes).expect("valid init ELF");
    let construction =
        frame_geometry::construction_frames(&image).expect("init fits frame geometry") as u64;
    assert!(
        construction <= h.admitted_used,
        "budgets/served-init-headroom.toml is stale for ABSD_FSD_ACCOUNTED={mode} ({}): \
         init's construction charge {construction} exceeds the measured ownership at admission {}; \
         re-run the census for that mode",
        fsd_profile_name(mode),
        h.admitted_used
    );
    construction
}

/// The E24 development profile's init budget for one FSD mode, from its
/// record entry. A mode the record has no entry for is refused.
fn served_init_headroom(mode: &str) -> InitHeadroom {
    served_init_headroom_entries()
        .remove(mode)
        .unwrap_or_else(|| {
            panic!(
                "budgets/served-init-headroom.toml has no entry for ABSD_FSD_ACCOUNTED={mode} \
                 ([{}]): refusing to build; record an e24-init-census for that mode",
                fsd_profile_name(mode)
            )
        })
}

/// The E24 development profile's init budget, from its record.
struct InitHeadroom {
    headroom: u64,
    admitted_used: u64,
    build_record: String,
}

/// budgets/served-init-headroom.toml: one entry per FSD mode, each a
/// `[legacy]` (ABSD_FSD_ACCOUNTED=0) or `[accounted]` (=1) table of
/// `key = value` lines (integers, or quoted strings for provenance). Every
/// entry present is validated; returns each entry's derived headroom and a
/// one-line build record (its figures, the record file's
/// SHA-256 and the entry used), keyed by mode.
fn served_init_headroom_entries() -> std::collections::BTreeMap<String, InitHeadroom> {
    const PATH: &str = "budgets/served-init-headroom.toml";
    println!("cargo:rerun-if-changed={PATH}");
    let text = fs::read_to_string(PATH).expect("read the served-init headroom record");
    let mut tables: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>> =
        std::collections::BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let mode = match name {
                "legacy" => "0",
                "accounted" => "1",
                _ => panic!("{PATH}: unknown entry [{name}] (legacy or accounted)"),
            };
            assert!(
                tables.insert(mode.to_owned(), Default::default()).is_none(),
                "{PATH}: duplicate entry [{name}]"
            );
            current = Some(mode.to_owned());
            continue;
        }
        let mode = current.as_ref().unwrap_or_else(|| {
            panic!("{PATH}: {line}: key outside a [legacy] or [accounted] entry")
        });
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("{PATH}: not key = value: {line}"));
        let values = tables.get_mut(mode).expect("current entry");
        let previous = values.insert(key.trim().to_owned(), value.trim().to_owned());
        assert!(previous.is_none(), "{PATH}: duplicate {key}");
    }
    assert!(
        !tables.is_empty(),
        "{PATH}: no [legacy] or [accounted] entry"
    );
    let digest = Command::new("sha256sum")
        .arg(PATH)
        .output()
        .expect("record digest");
    assert!(digest.status.success(), "record digest failed");
    let digest = String::from_utf8(digest.stdout).expect("digest UTF-8")[..64].to_owned();
    tables
        .into_iter()
        .map(|(mode, values)| {
            let entry = served_init_headroom_entry(PATH, &mode, &values, &digest);
            (mode, entry)
        })
        .collect()
}

fn served_init_headroom_entry(
    path: &str,
    mode: &str,
    values: &std::collections::BTreeMap<String, String>,
    digest: &str,
) -> InitHeadroom {
    let name = fsd_profile_name(mode);
    let number = |key: &str| -> u64 {
        values
            .get(key)
            .unwrap_or_else(|| panic!("{path} [{name}]: missing {key}"))
            .parse()
            .unwrap_or_else(|_| panic!("{path} [{name}]: {key} is not a number"))
    };
    // Measurement identity: provenance for the landing gate
    // (scripts/check-init-headroom-identity.py), which judges freshness
    // against the candidate pair. The build checks only their presence.
    for key in [
        "evidence",
        "evidence_sha256",
        "margin_reason",
        "measured_kernel",
        "measured_platform",
        "measured_features",
        "fsd_accounted",
        "identity_sha256",
        "census_iso_sha256",
        "kernel_elf_sha256",
        "init_elf_sha256",
    ] {
        let value = values
            .get(key)
            .unwrap_or_else(|| panic!("{path} [{name}]: missing {key}"));
        assert!(
            value.len() > 2 && value.starts_with('"') && value.ends_with('"'),
            "{path} [{name}]: {key} must be a non-empty quoted string"
        );
    }
    // A census runner's interim record (lab-only, never landed) labels its
    // entries LAB BOOTSTRAP with an all-zero evidence hash. Only the census
    // build itself (kernel feature e24-init-census, which the census route
    // adds to the served features) may use such an entry; any other build
    // refuses it rather than admit or bound init by unmeasured figures.
    let lab = values["evidence_sha256"]
        .trim_matches('"')
        .bytes()
        .all(|b| b == b'0')
        || values.values().any(|value| value.contains("LAB BOOTSTRAP"));
    assert!(
        !lab || env::var_os("CARGO_FEATURE_E24_INIT_CENSUS").is_some(),
        "{path} [{name}]: lab bootstrap entry (not a measurement): only an e24-init-census \
         build may use it"
    );
    // The entry names the mode it measured; it must be the table's mode.
    assert_eq!(
        values["fsd_accounted"].trim_matches('"'),
        mode,
        "{path} [{name}]: fsd_accounted is not this entry's mode"
    );
    let record = frame_geometry::InitHeadroomRecord {
        ram_mib: number("ram_mib"),
        admitted_used: number("admitted_used"),
        startup_peak: number("startup_peak"),
        steady_peak: number("steady_peak"),
        life_peak: number("life_peak"),
        margin: number("margin"),
        headroom: number("headroom"),
    };
    let known = [
        "ram_mib",
        "admitted_used",
        "startup_peak",
        "steady_peak",
        "life_peak",
        "margin",
        "headroom",
        "evidence",
        "evidence_sha256",
        "margin_reason",
        "measured_kernel",
        "measured_platform",
        "measured_features",
        "fsd_accounted",
        "identity_sha256",
        "census_iso_sha256",
        "kernel_elf_sha256",
        "init_elf_sha256",
    ];
    for key in values.keys() {
        assert!(
            known.contains(&key.as_str()),
            "{path} [{name}]: unknown key {key}"
        );
    }
    let headroom = frame_geometry::derive_init_headroom(&record)
        .unwrap_or_else(|why| panic!("{path} [{name}] refused: {why}"));
    let hex = values["evidence_sha256"].trim_matches('"');
    assert!(
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "{path} [{name}]: evidence_sha256 must be 64 hex digits"
    );
    InitHeadroom {
        headroom,
        admitted_used: record.admitted_used,
        build_record: format!(
            "growth={} margin={} ram_mib={} record_sha256={digest} entry={name}",
            record.life_peak - record.admitted_used,
            record.margin,
            record.ram_mib
        ),
    }
}
