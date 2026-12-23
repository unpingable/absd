use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=ABSD_USER_LINUX_L1");
    let linux_l1 = env::var("ABSD_USER_LINUX_L1").unwrap_or_else(|_| "0".into());
    assert!(["0", "1"].contains(&linux_l1.as_str()));
    if linux_l1 == "1" {
        let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir"))
            .parent()
            .expect("kernel root")
            .join("tests/fixtures/linux-l1");
        let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
        let object = out.join("linux_l1.o");
        let image = out.join("linux_l1.elf");
        for name in ["linux_l1.S", "linux_l1.ld"] {
            println!("cargo:rerun-if-changed={}", root.join(name).display());
        }
        assert!(
            std::process::Command::new("as")
                .arg("--64")
                .arg("-o")
                .arg(&object)
                .arg(root.join("linux_l1.S"))
                .status()
                .expect("assemble Linux L1 fixture")
                .success()
        );
        assert!(
            std::process::Command::new("ld")
                .arg("-static")
                .arg("-T")
                .arg(root.join("linux_l1.ld"))
                .arg("-o")
                .arg(&image)
                .arg(&object)
                .status()
                .expect("link Linux L1 fixture")
                .success()
        );
        println!("cargo:rerun-if-env-changed=ABSD_LINUX_L1_FIXTURE_EMBED");
        println!(
            "cargo:rustc-env=ABSD_LINUX_L1_FIXTURE_EMBED={}",
            image.display()
        );
    } else {
        embed("ABSD_LINUX_L1_FIXTURE_EMBED", "linux_l1.elf");
    }
    println!("cargo:rerun-if-env-changed=ABSD_USER_LINUX_L2");
    let linux_l2 = env::var("ABSD_USER_LINUX_L2").unwrap_or_else(|_| "0".into());
    assert!(["0", "1"].contains(&linux_l2.as_str()));
    println!("cargo:rerun-if-env-changed=ABSD_LINUX_L2_BUSYBOX");
    println!("cargo:rustc-check-cfg=cfg(absd_negative_full)");
    println!("cargo:rerun-if-env-changed=ABSD_L2_NEGATIVE_FULL");
    if env::var("ABSD_L2_NEGATIVE_FULL").as_deref() == Ok("1") {
        println!("cargo:rustc-cfg=absd_negative_full");
    }
    if let Ok(path) = env::var("ABSD_LINUX_L2_BUSYBOX") {
        println!("cargo:rerun-if-changed={path}");
    }
    if linux_l2 == "1" {
        let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir"))
            .parent()
            .expect("kernel root")
            .join("tests/fixtures/linux-l2");
        let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
        let object = out.join("declared_image.o");
        let image = out.join("declared_image.elf");
        let source = root.join("declared_image.S");
        println!("cargo:rerun-if-changed={}", source.display());
        assert!(
            std::process::Command::new("as")
                .arg("--64")
                .arg("--defsym")
                .arg("LINUX_ORACLE=0")
                .arg("-o")
                .arg(&object)
                .arg(&source)
                .status()
                .expect("assemble declared-image fixture")
                .success()
        );
        assert!(
            std::process::Command::new("ld")
                .arg("-pie")
                .arg("--no-dynamic-linker")
                .arg("-z")
                .arg("pack-relative-relocs")
                .arg("--build-id=0x000102030405060708090a0b0c0d0e0f10111213")
                .arg("-o")
                .arg(&image)
                .arg(&object)
                .status()
                .expect("link declared-image fixture")
                .success()
        );
        let supervised_object = out.join("supervised_tp_image.o");
        assert!(
            std::process::Command::new("as")
                .arg("--64")
                .arg("--defsym")
                .arg("LINUX_ORACLE=0")
                .arg("--defsym")
                .arg("LINUX_SUPERVISED=1")
                .arg("-o")
                .arg(&supervised_object)
                .arg(&source)
                .status()
                .expect("assemble supervised-TP fixture")
                .success()
        );
        let supervised = out.join("supervised_tp_image.elf");
        assert!(
            std::process::Command::new("ld")
                .arg("-pie")
                .arg("--no-dynamic-linker")
                .arg("-z")
                .arg("pack-relative-relocs")
                .arg("--build-id=0x000102030405060708090a0b0c0d0e0f10111213")
                .arg("--entry=supervised_tp_entry")
                .arg("-o")
                .arg(&supervised)
                .arg(&supervised_object)
                .status()
                .expect("link supervised-TP fixture")
                .success()
        );
        println!(
            "cargo:rustc-env=ABSD_SUPERVISED_TP_IMAGE_EMBED={}",
            supervised.display()
        );
        for (name, fault, pairs) in [
            ("memory_ops", 0, 0),
            ("memory_fault", 1, 0),
            ("memory_stress", 0, 1024),
        ] {
            let source = root.join("memory_ops.S");
            println!("cargo:rerun-if-changed={}", source.display());
            let object = out.join(format!("{name}.o"));
            assert!(
                std::process::Command::new("as")
                    .arg("--64")
                    .arg("--defsym")
                    .arg(format!("FAULT_AFTER_RELEASE={fault}"))
                    .arg("--defsym")
                    .arg("ABSD_RULES=1")
                    .arg("--defsym")
                    .arg(format!("REPEAT_PAIRS={pairs}"))
                    .arg("-o")
                    .arg(&object)
                    .arg(&source)
                    .status()
                    .expect("assemble memory fixture")
                    .success()
            );
            let image = out.join(format!("{name}.elf"));
            assert!(
                std::process::Command::new("ld")
                    .arg("-pie")
                    .arg("--no-dynamic-linker")
                    .arg("-z")
                    .arg("pack-relative-relocs")
                    .arg("--build-id=0x000102030405060708090a0b0c0d0e0f10111213")
                    .arg("-o")
                    .arg(&image)
                    .arg(&object)
                    .status()
                    .expect("link memory fixture")
                    .success()
            );
            let variable = match name {
                "memory_ops" => "ABSD_MEMORY_OPS_IMAGE_EMBED",
                "memory_fault" => "ABSD_MEMORY_FAULT_IMAGE_EMBED",
                "memory_stress" => "ABSD_MEMORY_STRESS_IMAGE_EMBED",
                _ => unreachable!(),
            };
            println!("cargo:rustc-env={variable}={}", image.display());
        }
        for (name, controller_loss, release_before_reply, write_errors) in [
            ("transfer", 0, 0, 0),
            ("transfer_loss", 1, 0, 0),
            ("transfer_release", 0, 1, 0),
            ("transfer_error", 0, 0, 1),
            ("transfer_spin", 2, 0, 0),
        ] {
            let source = root.join("transfer.S");
            println!("cargo:rerun-if-changed={}", source.display());
            let object = out.join(format!("{name}.o"));
            assert!(
                std::process::Command::new("as")
                    .arg("--64")
                    .arg("--defsym")
                    .arg(format!("CONTROLLER_LOSS={controller_loss}"))
                    .arg("--defsym")
                    .arg(format!("RELEASE_BEFORE_REPLY={release_before_reply}"))
                    .arg("--defsym")
                    .arg("SHORT_NATIVE_WRITE=1")
                    .arg("--defsym")
                    .arg(format!("WRITE_ERRORS={write_errors}"))
                    .arg("-o")
                    .arg(&object)
                    .arg(&source)
                    .status()
                    .expect("assemble transfer fixture")
                    .success()
            );
            let image = out.join(format!("{name}.elf"));
            assert!(
                std::process::Command::new("ld")
                    .arg("-pie")
                    .arg("--no-dynamic-linker")
                    .arg("-z")
                    .arg("pack-relative-relocs")
                    .arg("--build-id=0x000102030405060708090a0b0c0d0e0f10111213")
                    .arg("-o")
                    .arg(&image)
                    .arg(&object)
                    .status()
                    .expect("link transfer fixture")
                    .success()
            );
            let variable = match name {
                "transfer" => "ABSD_TRANSFER_IMAGE_EMBED",
                "transfer_loss" => "ABSD_TRANSFER_LOSS_IMAGE_EMBED",
                "transfer_release" => "ABSD_TRANSFER_RELEASE_IMAGE_EMBED",
                "transfer_error" => "ABSD_TRANSFER_ERROR_IMAGE_EMBED",
                "transfer_spin" => "ABSD_TRANSFER_SPIN_IMAGE_EMBED",
                _ => unreachable!(),
            };
            println!("cargo:rustc-env={variable}={}", image.display());
        }
        let musl_object = out.join("musl_startup.o");
        let musl_source = root.join("musl_startup.S");
        println!("cargo:rerun-if-changed={}", musl_source.display());
        assert!(
            std::process::Command::new("as")
                .arg("--64")
                .arg("-o")
                .arg(&musl_object)
                .arg(&musl_source)
                .status()
                .expect("assemble musl fixture")
                .success()
        );
        let musl_image = out.join("musl_startup.elf");
        assert!(
            std::process::Command::new("ld")
                .arg("-pie")
                .arg("--no-dynamic-linker")
                .arg("-z")
                .arg("pack-relative-relocs")
                .arg("--build-id=0x000102030405060708090a0b0c0d0e0f10111213")
                .arg("-o")
                .arg(&musl_image)
                .arg(&musl_object)
                .status()
                .expect("link musl fixture")
                .success()
        );
        println!(
            "cargo:rustc-env=ABSD_MUSL_IMAGE_EMBED={}",
            musl_image.display()
        );
        let bulk_object = out.join("linux_l2_bulk.o");
        let bulk_source = root.join("linux_l2_bulk.S");
        println!("cargo:rerun-if-changed={}", bulk_source.display());
        assert!(
            std::process::Command::new("as")
                .arg("--64")
                .arg("-o")
                .arg(&bulk_object)
                .arg(&bulk_source)
                .status()
                .expect("assemble bulk Linux fixture")
                .success()
        );
        let bulk_image = out.join("linux_l2_bulk.elf");
        assert!(
            std::process::Command::new("ld")
                .arg("-pie")
                .arg("--no-dynamic-linker")
                .arg("-z")
                .arg("pack-relative-relocs")
                .arg("--build-id=0x000102030405060708090a0b0c0d0e0f10111213")
                .arg("-o")
                .arg(&bulk_image)
                .arg(&bulk_object)
                .status()
                .expect("link bulk Linux fixture")
                .success()
        );
        println!(
            "cargo:rustc-env=ABSD_LINUX_L2_BULK_IMAGE={}",
            bulk_image.display()
        );
        let publication = out.join("publication_image.elf");
        assert!(
            std::process::Command::new("ld")
                .arg("-pie")
                .arg("--no-dynamic-linker")
                .arg("-z")
                .arg("pack-relative-relocs")
                .arg("--build-id=0x000102030405060708090a0b0c0d0e0f10111213")
                .arg("--entry=publication_linux_exit")
                .arg("-o")
                .arg(&publication)
                .arg(&object)
                .status()
                .expect("link supervised-publication fixture")
                .success()
        );
        println!(
            "cargo:rustc-env=ABSD_DECLARED_IMAGE_EMBED={}",
            image.display()
        );
        println!(
            "cargo:rustc-env=ABSD_PUBLICATION_IMAGE_EMBED={}",
            publication.display()
        );
    } else {
        embed("ABSD_DECLARED_IMAGE_EMBED", "declared_image.elf");
        embed("ABSD_SUPERVISED_TP_IMAGE_EMBED", "supervised_tp_image.elf");
        embed("ABSD_MEMORY_OPS_IMAGE_EMBED", "memory_ops.elf");
        embed("ABSD_MEMORY_FAULT_IMAGE_EMBED", "memory_fault.elf");
        embed("ABSD_MEMORY_STRESS_IMAGE_EMBED", "memory_stress.elf");
        embed("ABSD_TRANSFER_IMAGE_EMBED", "transfer.elf");
        embed("ABSD_TRANSFER_LOSS_IMAGE_EMBED", "transfer_loss.elf");
        embed("ABSD_TRANSFER_RELEASE_IMAGE_EMBED", "transfer_release.elf");
        embed("ABSD_TRANSFER_ERROR_IMAGE_EMBED", "transfer_error.elf");
        embed("ABSD_TRANSFER_SPIN_IMAGE_EMBED", "transfer_spin.elf");
        embed("ABSD_MUSL_IMAGE_EMBED", "musl_startup.elf");
        embed("ABSD_LINUX_L2_BULK_IMAGE", "linux_l2_bulk.elf");
        embed("ABSD_PUBLICATION_IMAGE_EMBED", "publication_image.elf");
    }
    println!("cargo:rerun-if-env-changed=ABSD_FSD_ACCOUNTED");
    let accounted = env::var("ABSD_FSD_ACCOUNTED").unwrap_or_else(|_| "0".into());
    assert!(
        ["0", "1"].contains(&accounted.as_str()),
        "ABSD_FSD_ACCOUNTED must be 0 or 1"
    );
    println!("cargo:rustc-env=ABSD_FSD_ACCOUNTED={accounted}");
    println!("cargo:rerun-if-env-changed=ABSD_LOGD_FAULT");
    let logd_fault = env::var("ABSD_LOGD_FAULT").unwrap_or_else(|_| "0".into());
    assert!(
        ["0", "1"].contains(&logd_fault.as_str()),
        "ABSD_LOGD_FAULT must be 0 or 1"
    );
    println!("cargo:rustc-env=ABSD_LOGD_FAULT={logd_fault}");
    // E24 development profile: the kernel build.rs derives init's headroom
    // from its record; empty (the fixed total) in every other build.
    for name in [
        "ABSD_SERVED_INIT_HEADROOM",
        "ABSD_SERVED_INIT_HEADROOM_RECORD",
    ] {
        println!("cargo:rerun-if-env-changed={name}");
        println!(
            "cargo:rustc-env={name}={}",
            env::var(name).unwrap_or_default()
        );
    }
    // The outer build validates the optional ELF and selects the same
    // cfg for its catalog. Do not link this child's supervisor by default.
    println!("cargo:rustc-check-cfg=cfg(absd_transport)");
    println!("cargo:rerun-if-env-changed=ABSD_TRANSPORT_PRESENT");
    if env::var("ABSD_TRANSPORT_PRESENT").as_deref() == Ok("1") {
        println!("cargo:rustc-cfg=absd_transport");
    }
    println!("cargo:rerun-if-env-changed=ABSD_LOGD_PRESENT");
    println!(
        "cargo:rustc-env=ABSD_LOGD_PRESENT={}",
        env::var("ABSD_LOGD_PRESENT").unwrap_or_default()
    );
    println!("cargo:rerun-if-env-changed=ABSD_LOCAL_CONSOLE");
    if let Ok(value) = env::var("ABSD_LOCAL_CONSOLE") {
        assert!(
            value == "0" || value == "1",
            "ABSD_LOCAL_CONSOLE must be 0 or 1"
        );
    }
    println!("cargo:rerun-if-env-changed=ABSD_USER_SUCCESSOR");
    println!("cargo:rerun-if-env-changed=ABSD_USER_SESSION");
    if env::var("ABSD_USER_SESSION").as_deref() == Ok("1")
        && env::var("ABSD_USER_SUCCESSOR").as_deref() != Ok("1")
    {
        panic!("ABSD_USER_SESSION requires ABSD_USER_SUCCESSOR=1");
    }
    println!("cargo:rerun-if-env-changed=ABSD_EXTERNAL_USER_ELF");
    let digest = if env::var("ABSD_USER_SUCCESSOR").as_deref() == Ok("1") {
        env::var_os("ABSD_EXTERNAL_USER_ELF")
            .map(|path| {
                println!("cargo:rerun-if-changed={}", PathBuf::from(&path).display());
                let result = std::process::Command::new("sha256sum")
                    .arg(path)
                    .output()
                    .expect("ELF digest");
                assert!(result.status.success(), "ELF digest failed");
                String::from_utf8(result.stdout).expect("digest UTF-8")[..64].to_owned()
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    println!("cargo:rustc-env=ABSD_MWM_SUCCESSOR_SHA={digest}");
    embed("ABSD_RESERVATION_ACTOR_EMBED", "reservation-actor.elf");
    embed("ABSD_CAPABILITY_ACTOR_EMBED", "capability-actor.elf");
    embed(
        "ABSD_AUTHORITY_EFFECT_CHILD_EMBED",
        "authority-effect-child.elf",
    );
    embed("ABSD_EXTERNAL_INPUT_EMBED", "external-input.bin");
    embed(
        "ABSD_EXTERNAL_READER_INPUT_EMBED",
        "external-reader-input.bin",
    );
    embed("ABSD_BROKER_POLICY_EMBED", "broker-policy.txt");
    println!("cargo:rerun-if-env-changed=ABSD_EXTERNAL_READER_PRESENT");
    let present = env::var("ABSD_EXTERNAL_READER_PRESENT").unwrap_or_default();
    println!("cargo:rustc-env=ABSD_EXTERNAL_READER_PRESENT={present}");
    println!("cargo:rerun-if-env-changed=ABSD_MAINTENANCE_INSPECTOR_PRESENT");
    let inspector = env::var("ABSD_MAINTENANCE_INSPECTOR_PRESENT").unwrap_or_default();
    println!("cargo:rustc-env=ABSD_MAINTENANCE_INSPECTOR_PRESENT={inspector}");
    println!("cargo:rerun-if-env-changed=ABSD_FILE_SERVER_PRESENT");
    let server = env::var("ABSD_FILE_SERVER_PRESENT").unwrap_or_default();
    println!("cargo:rustc-env=ABSD_FILE_SERVER_PRESENT={server}");
    // A qualification boot's NIC-worker deadline in ticks; empty means the
    // default hour (init `NET_WAIT_TICKS_DEFAULT`).
    println!("cargo:rerun-if-env-changed=ABSD_NET_WAIT_TICKS");
    let ticks = env::var("ABSD_NET_WAIT_TICKS").unwrap_or_default();
    assert!(
        ticks.is_empty() || ticks.parse::<u64>().is_ok_and(|value| value > 0),
        "ABSD_NET_WAIT_TICKS must be a positive number of ticks"
    );
    println!("cargo:rustc-env=ABSD_NET_WAIT_TICKS={ticks}");
    // Dedicated first-import image: a fixed ten-minute format allowance.
    println!("cargo:rerun-if-env-changed=ABSD_FORMAT_IMPORT");
    let format = env::var("ABSD_FORMAT_IMPORT").unwrap_or_default();
    assert!(
        format.is_empty() || format == "1",
        "ABSD_FORMAT_IMPORT must be empty or 1"
    );
    println!("cargo:rustc-env=ABSD_FORMAT_IMPORT={format}");
    // A dedicated enrollment image (init `ENROLL_STREAM`): empty or 1.
    println!("cargo:rerun-if-env-changed=ABSD_ENROLL_STREAM");
    let enroll = env::var("ABSD_ENROLL_STREAM").unwrap_or_default();
    assert!(
        enroll.is_empty() || enroll == "1",
        "ABSD_ENROLL_STREAM must be empty or 1"
    );
    println!("cargo:rustc-env=ABSD_ENROLL_STREAM={enroll}");
}

/// Exposes one embedded input file to init as `include_bytes!(env!(name))`,
/// an empty file when none was supplied.
fn embed(name: &str, default_name: &str) {
    println!("cargo:rerun-if-env-changed={name}");
    let path = match env::var_os(name).filter(|value| !value.is_empty()) {
        Some(value) => {
            let path = PathBuf::from(value);
            println!("cargo:rerun-if-changed={}", path.display());
            path.canonicalize()
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        }
        None => {
            let path = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join(default_name);
            fs::write(&path, []).expect("create empty external input");
            path
        }
    };
    println!("cargo:rustc-env={name}={}", path.display());
}
