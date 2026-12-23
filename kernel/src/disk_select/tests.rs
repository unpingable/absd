extern crate std;
use super::*;

fn line(words: &str) -> Disk {
    select(words.split(' ').map(str::as_bytes))
}

#[test]
fn each_disk_word_names_its_disk_in_the_block_probes_order() {
    assert_eq!(line("shell"), Disk::Default);
    assert_eq!(line("shell block-module"), Disk::Module);
    assert_eq!(line("shell virtio-blk=a"), Disk::Virtio);
    assert_eq!(line("shell virtio-blk-write=a"), Disk::Virtio);
    assert_eq!(line("shell ahci-disk=a"), Disk::Ahci);
    assert_eq!(line("shell ahci-write=a"), Disk::Ahci);
    assert_eq!(line("shell ahci-disk="), Disk::Ahci);
    // The block probe's precedence: module, virtio, AHCI.
    assert_eq!(line("ahci-disk=a virtio-blk=b block-module"), Disk::Module);
    assert_eq!(line("ahci-disk=a virtio-blk=b"), Disk::Virtio);
    // Look-alikes name nothing.
    assert_eq!(line("block-modules ahci-diskx virtio-blkx"), Disk::Default);
    assert!(Disk::Default.nvme());
    for disk in [Disk::Module, Disk::Virtio, Disk::Ahci] {
        assert!(!disk.nvme(), "{disk:?}");
    }
}

fn code(source: &str) -> std::string::String {
    source
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<std::vec::Vec<_>>()
        .join("\n")
}

/// Resolved once (`bind_admit::parse`) and consumed everywhere: no other
/// path reads the disk words to decide which device is the disk.
#[test]
fn the_disk_is_resolved_once_and_consumed_everywhere() {
    let parse = code(include_str!("../bind_admit.rs"));
    assert_eq!(parse.matches("seen.note(word)").count(), 1);
    assert!(parse.contains("found.disk = seen.disk();"));
    assert!(parse.contains("let nvme = disk.nvme()"));
    let contain = code(include_str!("../dma_contain.rs"));
    assert!(contain.contains("if word.nvme.is_some() && !disk.nvme() {"));
    assert!(!contain.contains("virtio-blk-write=\") || "));
    let plan = code(include_str!("../bind_plan.rs"));
    assert!(plan.contains("if !request.disk.nvme()"));
    // The block probe branches on the value, not on its option structs.
    let block = code(include_str!("../block.rs"));
    assert!(block.contains("match disk {"));
    assert!(!block.contains("let virtio_named = "));
    assert!(!block.contains("let ahci_disk = "));
    // The kernel passes the one value it parsed.
    let main = code(include_str!("../main.rs"));
    assert!(main.contains("bind::disk(),"));
    for source in [&contain, &plan, &block, &main] {
        assert!(!source.contains("disk_select::select("));
        assert!(!source.contains("OTHER_DISK_WORDS"));
    }
}

/// Audit #8: the contain check and the plan's started drivers read one AHCI
/// identity rule (before, each restated the three words). Does not compile
/// at 6cb1e9d0 (`ahci_identity` is new there).
#[test]
fn the_contain_check_and_the_plan_share_one_ahci_identity() {
    let word = crate::dma_contain::parse(b"ahci@00:07.0").unwrap();
    for identity in AHCI_IDENTITY_WORDS {
        let selected = |w: &[u8]| w == identity;
        assert!(ahci_identity(selected));
        let [(driver, started), _, _, _] =
            crate::bind_admit::started_drivers(Disk::Default, selected);
        assert_eq!((driver, started), ("ahci", true));
        let disk = if identity == b"maintenance-target=" {
            Disk::Default
        } else {
            Disk::Ahci
        };
        assert_eq!(
            crate::dma_contain::check_options(&word, |w| w == identity, selected, disk),
            Ok(()),
            "{}",
            std::string::String::from_utf8_lossy(identity)
        );
    }
    let none = |_: &[u8]| false;
    assert!(!ahci_identity(none));
    assert_eq!(
        crate::dma_contain::check_options(&word, none, none, Disk::Default),
        Err(crate::dma_contain::WordRefusal::NeedsDisk)
    );
}

/// The brief's VT-d cases (lane generic-contain-consolidate-20261204): the
/// extended (VT-d) grammar refuses an NVMe target beside a virtio disk, and
/// the explicit check takes the one resolved value. Already held at
/// 6cb1e9d0 (src/dma_contain.rs:424 `NvmeNotTheDisk`); pinned here.
#[test]
fn the_vtd_grammar_refuses_an_nvme_beside_a_virtio_disk() {
    let named = crate::dma_contain::parse_named(b"nvme@04:00.0,i219@00:1f.6").unwrap();
    assert!(named.extended());
    let on =
        |words: &'static [&'static [u8]]| move |w: &[u8]| words.iter().any(|x| w.starts_with(x));
    let base: &'static [&'static [u8]] = &[b"net-i219", b"net-probe"];
    assert_eq!(
        crate::dma_contain::check_named_options(&named, on(base), on(base), Disk::Default),
        Ok(())
    );
    assert!(
        crate::dma_contain::check_named_options(&named, on(base), on(base), Disk::Virtio).is_err()
    );
    let virtio: &'static [&'static [u8]] = &[b"net-i219", b"net-probe", b"virtio-blk="];
    assert!(
        crate::dma_contain::check_named_options(
            &named,
            on(virtio),
            on(virtio),
            select([b"virtio-blk=x".as_slice()])
        )
        .is_err()
    );
    // No ATA after a failed NVMe on either backend: the facade's `active`
    // (AMD-Vi or VT-d) returns before the legacy probe.
    let block = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/block.rs"),
    )
    .unwrap();
    let gate = block
        .find("    if installed || crate::contain::active() {\n        return Err(BlockError::Absent);\n    }")
        .expect("the contain boot's no-fallback return");
    assert!(gate < block.find("ata::probe()").unwrap());
    assert!(block[..gate].contains("NVME UNAVAILABLE"));
}
