extern crate std;
use super::*;
use crate::amdvi::scope::Driver;
use crate::amdvi::{self, IOVA_LIMIT};
use std::string::String;
use std::vec::Vec;

/// The driver's source, read as text: the structures it hands the
/// controller are enumerated from here, not from [`ROLES`].
const DRIVER: &str = include_str!("../nvme.rs");
const DMA_SEAM: &str = include_str!("../dma.rs");

/// The driver's source without comments, so prose cannot satisfy a check.
fn code(source: &str) -> String {
    source
        .lines()
        .map(|line| match line.find("//") {
            Some(at) => &line[..at],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `const NAME: usize = N;` in the driver.
fn index(name: &str) -> usize {
    let code = code(DRIVER);
    let needle = std::format!("const {name}: usize = ");
    let at = code
        .find(&needle)
        .unwrap_or_else(|| panic!("{name} not declared"))
        + needle.len();
    code[at..]
        .split(';')
        .next()
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// One set's pages at distinct, aligned addresses.
fn set() -> [u64; PAGES] {
    core::array::from_fn(|at| 0x0040_0000 + at as u64 * PAGE)
}

/// What the controller is given, enumerated by hand from the driver's code
/// paths (the test below checks each against src/nvme.rs), with the access
/// the specification's direction implies: (where it reaches the
/// controller, the driver's page name, device reads, device writes).
const HANDED: [(&str, &str, bool, bool); PAGES] = [
    ("write64(REG_ASQ", "ADMIN_SQ", true, false),
    ("write64(REG_ACQ", "ADMIN_CQ", false, true),
    ("ADMIN_CREATE_SQ", "IO_SQ", true, false),
    ("ADMIN_CREATE_CQ", "IO_CQ", false, true),
    ("ADMIN_IDENTIFY", "IDENTIFY", false, true),
    ("IO_READ", "BOUNCE", false, true),
];

fn expected(pages: &[u64; PAGES], writes: bool) -> Vec<(u64, Perm)> {
    let mut want: Vec<(usize, Perm)> = HANDED
        .iter()
        .map(|&(_, name, read, write)| {
            let write_data = name == "BOUNCE" && writes;
            (
                index(name),
                Perm {
                    read: read || write_data,
                    write,
                },
            )
        })
        .collect();
    want.sort_by_key(|&(at, _)| at);
    want.into_iter()
        .map(|(at, perm)| (pages[at], perm))
        .collect()
}

#[test]
fn the_grant_is_exactly_the_structures_the_driver_hands_the_controller() {
    for writes in [false, true] {
        let grant = grant(&set(), writes).unwrap();
        assert_eq!(
            grant.pages(),
            &expected(&set(), writes)[..],
            "writes={writes}"
        );
        assert!(grant.pages().len() <= MAX_PAGES);
    }
    // The names are the driver's, page for page.
    let grant = grant(&set(), false).unwrap();
    for &(_, name, _, _) in &HANDED {
        let role = grant.role(index(name));
        assert_eq!(
            role,
            match name {
                "ADMIN_SQ" => "asq",
                "ADMIN_CQ" => "acq",
                "IO_SQ" => "iosq",
                "IO_CQ" => "iocq",
                "IDENTIFY" => "identify",
                _ => "bounce",
            }
        );
    }
}

#[test]
fn the_driver_hands_the_controller_only_these_pages() {
    let code = code(DRIVER);
    // One buffer set is the six pages, by these names, and nothing else.
    assert!(code.contains("pub const DMA_PAGES: usize = 6;"));
    let mut names: Vec<&str> = HANDED.iter().map(|&(_, name, _, _)| name).collect();
    names.sort_unstable();
    let mut indices: Vec<usize> = names.iter().map(|name| index(name)).collect();
    indices.sort_unstable();
    assert_eq!(indices, (0..PAGES).collect::<Vec<_>>());
    let mut used: Vec<&str> = code
        .match_indices("page(")
        .filter_map(|(at, _)| {
            let rest = &code[at + 5..];
            let inner = &rest[..rest.find(')')?];
            let (_, name) = inner.split_once(',')?;
            Some(name.trim())
        })
        .filter(|name| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
        })
        .collect();
    used.sort_unstable();
    used.dedup();
    assert_eq!(
        used, names,
        "a page this test does not know reaches the driver"
    );
    // The queues the controller is told about are the set's.
    assert!(
        code.contains("address(page(set, ADMIN_SQ)),\n            address(page(set, ADMIN_CQ)),")
    );
    assert!(code.contains("address(page(set, IO_SQ)),\n            address(page(set, IO_CQ)),"));
    assert!(code.contains("found.write64(REG_ASQ, found.admin.submission);"));
    assert!(code.contains("found.write64(REG_ACQ, found.admin.completion);"));
    for (sink, _, _, _) in HANDED {
        assert!(code.contains(sink), "{sink}");
    }
    // Every address the controller is given: PRP1 (dwords 6-7) at five
    // sites: Identify, a data command, the oracle's read, and the two
    // Create I/O Queue commands. PRP2 (dwords 8-9) and the metadata
    // pointer (dwords 4-5) are never set.
    // Spacing-independent (Kimi r1a note): `x[8]=v` counts as `x[8] = v`.
    // Still a source check: a slice write or a helper that fills dwords
    // would pass it (HOLES N15).
    let dense: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let prp1 = dense.matches("[6]=").count() - dense.matches("[6]==").count();
    assert_eq!(prp1, 5, "a new PRP1 site");
    assert_eq!(
        dense.matches("[7]=").count() - dense.matches("[7]==").count(),
        5
    );
    for dword in ["[4]=", "[5]=", "[8]=", "[9]="] {
        let writes =
            dense.matches(dword).count() - dense.matches(&*std::format!("{dword}=")).count();
        assert_eq!(writes, 0, "dword {dword} is written");
    }
    assert!(code.contains("let data = address(page(self.set, IDENTIFY));"));
    assert!(code.contains("let data = address(page(self.set, BOUNCE));"));
    assert!(code.contains("create[6] = found.io.completion as u32;"));
    assert!(code.contains("create[6] = found.io.submission as u32;"));
    // No admin command beyond Identify and the two Create commands, so no
    // Set Features (host memory buffer), Doorbell Buffer Config or
    // namespace attachment ever gives the controller another address.
    let admin: Vec<&str> = code
        .lines()
        .filter(|line| line.trim_start().starts_with("const ADMIN_") && line.contains(": u8 ="))
        .collect();
    assert_eq!(admin.len(), 3, "{admin:?}");
    // The oracle's read takes any PRP1, only for a function a domain
    // contains outside contain mode; in contain mode the seam reports none.
    assert!(code.contains("if crate::dma::contained(found.identity.pci).is_none() {"));
    let seam = code_of_fn(
        DMA_SEAM,
        "pub fn contained(function: Function) -> Option<u16> {",
    );
    assert!(seam.contains("if contain_mode() {\n        return None;"));
}

/// The body of the one function whose signature line is `signature`.
fn code_of_fn(source: &str, signature: &str) -> String {
    let code = code(source);
    let start = code.find(signature).expect(signature);
    let end = code[start..].find("\n}\n").unwrap() + start;
    code[start..end].into()
}

#[test]
fn the_queues_are_read_or_written_never_both() {
    let grant = grant(&set(), true).unwrap();
    for (at, &(_, perm)) in grant.pages().iter().enumerate() {
        match grant.role(at) {
            "asq" | "iosq" => assert_eq!(perm, Perm::READ),
            "acq" | "iocq" | "identify" => assert_eq!(perm, Perm::WRITE),
            "bounce" => assert_eq!(perm, Perm::READ_WRITE),
            other => panic!("{other}"),
        }
    }
    // A boot that cannot write never lets the controller read the bounce.
    assert_eq!(grant_of(false).pages()[index("BOUNCE")].1, Perm::WRITE);
}

fn grant_of(writes: bool) -> Grant {
    grant(&set(), writes).unwrap()
}

#[test]
fn a_page_must_be_whole_nonzero_and_named_once() {
    let mut bad = set();
    bad[2] += 8;
    assert_eq!(grant(&bad, false).unwrap_err(), GrantError::Address(bad[2]));
    let mut zero = set();
    zero[0] = 0;
    assert_eq!(grant(&zero, false).unwrap_err(), GrantError::Address(0));
    let mut twice = set();
    twice[5] = twice[1];
    assert_eq!(
        grant(&twice, false).unwrap_err(),
        GrantError::Duplicate(twice[1])
    );
}

#[test]
fn the_operator_admits_an_nvme_grant_and_nothing_larger() {
    let full = grant_of(true);
    assert_eq!(full.pages().len(), MAX_PAGES);
    assert_eq!(Driver::Nvme.grant_limit(), MAX_PAGES);
    assert!(Driver::Nvme.grant_limit() < amdvi::MAX_GRANT);
    assert_eq!(amdvi::check_grant(full.pages(), IOVA_LIMIT, &[]), Ok(()));
    // The MSI window and the operator's own pages stay out.
    let mut msi = set();
    msi[3] = amdvi::MSI_START;
    let msi = grant(&msi, false).unwrap();
    assert_eq!(
        amdvi::check_grant(msi.pages(), IOVA_LIMIT, &[]),
        Err(amdvi::GrantError::Forbidden(amdvi::MSI_START))
    );
    let reserved = [(set()[4], set()[4] + PAGE)];
    assert_eq!(
        amdvi::check_grant(full.pages(), IOVA_LIMIT, &reserved),
        Err(amdvi::GrantError::Reserved(set()[4]))
    );
    // Two targets never share a page.
    let ahci = [(set()[5], Perm::READ_WRITE)];
    assert_eq!(
        amdvi::check_disjoint(&[full.pages(), &ahci]),
        Err(amdvi::GrantError::Overlap(set()[5]))
    );
}

#[test]
fn portable_write_build_allows_controller_to_fetch_only_the_data_buffer() {
    let permissions = |built, serial, portable| {
        let grant = grant(&set(), write_capable(built, serial, portable)).unwrap();
        grant.pages()[BOUNCE].1
    };
    assert_eq!(permissions(true, None, true), Perm::READ_WRITE);
    assert_eq!(permissions(false, None, true), Perm::WRITE);
    assert_eq!(permissions(true, None, false), Perm::WRITE);
    assert_eq!(permissions(true, Some(&b""[..]), false), Perm::WRITE);
    assert_eq!(
        permissions(true, Some(&b"named"[..]), false),
        Perm::READ_WRITE
    );
}
