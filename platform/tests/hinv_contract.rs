#[path = "../src/hinv.rs"]
#[allow(dead_code)]
mod hinv;
use hinv::*;

#[test]
fn cpuid_identity_decodes_extended_family_model_without_cpu_count() {
    let c = cpu_from(|leaf| match leaf {
        0 => [
            1,
            u32::from_le_bytes(*b"Auth"),
            u32::from_le_bytes(*b"cAMD"),
            u32::from_le_bytes(*b"enti"),
        ],
        1 => [0x00a20f12, 64 << 16, 0, 1 << 26],
        0x80000000 => [0x80000000, 0, 0, 0],
        _ => panic!("unavailable leaf queried"),
    });
    assert_eq!(c.vendor, "AuthenticAMD");
    assert_eq!((c.family, c.model, c.stepping), (25, 33, 2));
    let f = c.fact();
    assert!(f.text.contains("executing CPU"));
    assert!(!f.text.contains("64"));
    assert!(f.detail.contains("sse2"));
}

#[test]
fn cpu_brand_controls_are_escaped_and_unavailable_leaf_is_not_guessed() {
    let c = cpu_from(|leaf| match leaf {
        0 => [0, 0, 0, 0],
        0x80000000 => [0x80000004, 0, 0, 0],
        0x80000002 => [u32::from_le_bytes(*b"Bad\x1b"), 0, 0, 0],
        _ => [0; 4],
    });
    assert!(c.fact().text.contains("Bad\\x1b"));
    assert!(!c.fact().text.contains('\x1b'));
}

#[test]
fn managed_memory_is_not_installed_ram_or_the_test_allocation_limit() {
    let f = memory_fact(Ok(absd_runtime::FrameStats {
        free_frames: 256,
        allocated_frames: 768,
        allocation_limit: Some(800),
        frame_bytes: 4096,
    }));
    assert!(f.text.contains("4194304 bytes"));
    assert!(f.text.contains("installed capacity unknown"));
    assert!(f.detail.contains("allocation limit 800 frames"));
    assert!(
        memory_fact(Err(-1))
            .text
            .contains("inspection not authorized")
    );
}

#[test]
fn boot_controller_parser_requires_whole_producer_format_and_source() {
    assert!(boot_fact(b"NVME",b"NVME CONTROLLER pci=00:04.0 vendor=1b36 device=0010 version=00010400 vwc=1 serial=D model=Disk").is_some());
    // A contain boot's containment fields (kernel block.rs) come before the
    // device's serial and model: a live domain, or none.
    for fields in [
        " containment=vt-d domain=5",
        " containment=amd-vi domain=0",
        " containment=not-live",
        " containment=none",
    ] {
        let line = format!(
            "NVME CONTROLLER pci=00:08.0 vendor=1b36 device=0010 version=00010400 vwc=0{fields} serial=D model=QEMU NVMe Ctrl"
        );
        let fact = boot_fact(b"NVME", line.as_bytes()).expect(fields);
        let word = fields
            .split(' ')
            .nth(1)
            .unwrap()
            .strip_prefix("containment=")
            .unwrap();
        assert!(
            fact.text.contains(&format!(
                "model \"QEMU NVMe Ctrl\"; DMA containment {word} ("
            )),
            "{fields}"
        );
    }
    for fields in [
        " containment=",
        " containment=vt-d",
        " containment=none domain=1",
        " containment=amd-vi domain=",
        " containment=amd-vi domain=x",
        " containment=amd-vi domain=70000",
        " containment=contained",
        " containment=vt-d domain=5 extra",
        " domain=5 containment=vt-d",
        " containment=none containment=none",
    ] {
        let line = format!(
            "NVME CONTROLLER pci=00:08.0 vendor=1b36 device=0010 version=00010400 vwc=0{fields} serial=D model=Disk"
        );
        assert!(boot_fact(b"NVME", line.as_bytes()).is_none(), "{fields}");
    }
    // Device text is never containment (Codex r2 finding 2): a model or serial
    // that spells the fields is reported verbatim as the model, with no fact.
    for (serial, model) in [
        ("D", "Disk containment=vt-d domain=7"),
        ("D", "Disk containment=none"),
        ("containment=vt-d", "Disk"),
        ("D", "QEMU containment=amd-vi domain=0"),
    ] {
        let line = format!(
            "NVME CONTROLLER pci=00:08.0 vendor=1b36 device=0010 version=00010400 vwc=0 serial={serial} model={model}"
        );
        let fact = boot_fact(b"NVME", line.as_bytes()).expect(model);
        assert!(
            fact.text.contains(&format!("model \"{model}\" (")),
            "{model}"
        );
        assert!(!fact.text.contains("DMA containment"), "{model}");
    }
    assert!(boot_fact(b"AHCI", b"AHCI CONTROLLER pci=00:1f.2 vendor=8086 device=2922 port=3 serial=D model=Disk containment=none")
        .is_some_and(|fact| !fact.text.contains("DMA containment")));
    assert!(
        boot_fact(
            b"AHCI",
            b"AHCI CONTROLLER pci=00:1f.2 vendor=8086 device=2922 port=3 serial=D model=Disk"
        )
        .is_some()
    );
    for bad in [b"NVME CONTROLLER pci=00:04.0".as_slice(), b"NVME CONTROLLER pci=ff:ff.9 vendor=1b36 device=0010 version=00010400 vwc=1 serial=D model=Disk", b"NVME CONTROLLER pci=00:04.0 vendor=1b36 device=0010 version=00010400 vwc=1 serial=D model=Disk model=extra"] {
        assert!(boot_fact(b"NVME",bad).is_none());
    }
    assert!(boot_fact(b"fsd", b"BLOCK BACKEND nvme access=read-only").is_none());
    assert!(
        boot_fact(b"BLOCK", b"BLOCK BACKEND ata access=read-write")
            .unwrap()
            .text
            .contains("current state unknown")
    );
    assert!(boot_fact(b"BLOCK", b"BLOCK BACKEND nvme access=read-only suffix").is_none());
    // Kernel #232 adds `virtio`; each backend name is matched exactly.
    assert!(
        boot_fact(b"BLOCK", b"BLOCK BACKEND virtio access=read-write")
            .unwrap()
            .text
            .contains("selected virtio backend")
    );
    for bad in [
        b"BLOCK BACKEND virtio-blk access=read-only".as_slice(),
        b"BLOCK BACKEND virt access=read-only",
        b"BLOCK BACKEND VIRTIO access=read-only",
        b"BLOCK BACKEND sata access=read-only",
        b"BLOCK BACKEND  access=read-only",
    ] {
        assert!(boot_fact(b"BLOCK", bad).is_none());
    }
}

#[test]
fn absent_optional_sources_keep_distinct_reasons_and_class_filter() {
    let mut r = Report::default();
    r.facts.push(memory_fact(Err(-38)));
    let o = Options::parse(&["-c".into(), "memory".into()]).unwrap();
    let out = r.render(&o);
    assert!(out.contains("partial inventory, normal boot"));
    assert!(out.contains("installed capacity unknown"));
    assert!(!out.contains("disk:"));
    assert!(reason(-1).contains("inspection not authorized"));
    assert!(reason(-38).contains("inspection unsupported"));
    assert!(reason(-11).contains("busy"));
}

#[test]
fn snapshot_stops_at_its_record_budget() {
    let mut reads = 0;
    let h = history(|cursor| {
        reads += 1;
        cursor.0 += 1;
        let mut r = absd_runtime::kernel_log::Record {
            sequence: cursor.0,
            ticks: Some(1),
            severity: 6,
            flags: 0,
            source: [0; 16],
            source_len: 5,
            message: [0; 480],
            len: 39,
        };
        let text = b"BLOCK BACKEND nvme access=read-only";
        r.source[..5].copy_from_slice(b"BLOCK");
        r.len = text.len();
        r.message[..text.len()].copy_from_slice(text);
        Ok(absd_runtime::kernel_log::Read {
            record: Some(r),
            next: cursor.0 + 1,
            oldest: 1,
            end: 1000,
            lost: 0,
            producer_dropped: 0,
        })
    });
    assert_eq!(reads, 256);
    assert!(h.notices.iter().any(|n| n.contains("record budget")));
}

#[test]
fn history_authority_remains_visible_for_storage_filter() {
    let r = Report {
        history: Some(history(|_| Err(-1))),
        ..Report::default()
    };
    let o = Options::parse(&["-c".into(), "disk".into()]).unwrap();
    assert!(r.render(&o).contains("inspection not authorized"));
}

#[test]
fn partial_boot_fact_keeps_a_later_source_refusal_visible() {
    let report = Report {
        history: Some(History {
            facts: vec![boot_fact(b"BLOCK", b"BLOCK BACKEND ata access=read-only").unwrap()],
            unavailable: Some(reason(-1)),
            ..History::default()
        }),
        ..Report::default()
    };
    let options = Options::parse(&["-c".into(), "disk".into()]).unwrap();
    let text = report.render(&options);
    assert!(text.contains("selected ata backend"));
    assert!(text.contains("boot records: unavailable: inspection not authorized"));
}
