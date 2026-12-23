extern crate std;
use super::*;

const SETTLED: Settled = Settled {
    exposed: true,
    unit_usable: true,
    dte_blocked: true,
};

/// Every way a surface's settlement can be missing: the unit lost or
/// terminal (blocked or not), the block not completed, a never-exposed
/// surface on a lost unit.
const UNSETTLED: [Settled; 4] = [
    Settled {
        unit_usable: false,
        ..SETTLED
    },
    Settled {
        dte_blocked: false,
        ..SETTLED
    },
    Settled {
        unit_usable: false,
        dte_blocked: false,
        ..SETTLED
    },
    Settled {
        exposed: false,
        unit_usable: false,
        dte_blocked: false,
    },
];

const REQUESTER: u16 = 0x0501;

/// The one rule, for one path: no token without settlement under
/// enforcement; a token with it, and always without enforcement.
fn path_needs_settlement(path: Path) {
    for settled in UNSETTLED {
        assert_eq!(
            authorize(path, REQUESTER, Custody::Enforced(settled)),
            Err(Outcome::Lost),
            "{} stopped a device on {settled:?}",
            path.word()
        );
    }
    let stop = authorize(path, REQUESTER, Custody::Enforced(SETTLED)).expect("settled");
    assert_eq!(
        (stop.path(), stop.requester(), stop.basis()),
        (path, REQUESTER, Basis::Settled)
    );
    let never = Settled {
        exposed: false,
        dte_blocked: false,
        ..SETTLED
    };
    assert_eq!(
        authorize(path, REQUESTER, Custody::Enforced(never)).map(|s| s.basis()),
        Ok(Basis::NeverExposed)
    );
    assert_eq!(
        authorize(path, REQUESTER, Custody::Unenforced).map(|s| s.basis()),
        Ok(Basis::Unenforced)
    );
}

macro_rules! per_path {
    ($(fn $name:ident => $path:expr,)*) => {
        $(
            #[test]
            fn $name() {
                path_needs_settlement($path);
            }
        )*

        /// Every path has its test above.
        #[test]
        fn every_path_has_its_own_test() {
            let tested = [$($path),*];
            assert_eq!(tested.len(), Path::ALL.len());
            for path in Path::ALL {
                assert_eq!(tested.iter().filter(|p| **p == path).count(), 1, "{}", path.word());
            }
        }
    };
}

per_path! {
    fn ahci_revoke_needs_settlement => Path::AhciRevoke,
    fn ahci_terminal_needs_settlement => Path::AhciTerminal,
    fn ahci_withdraw_needs_settlement => Path::AhciWithdraw,
    fn ahci_retire_needs_settlement => Path::AhciRetire,
    fn ahci_probe_failure_needs_settlement => Path::AhciProbeFailure,
    fn ahci_exit_needs_settlement => Path::AhciExit,
    fn nvme_revoke_needs_settlement => Path::NvmeRevoke,
    fn nvme_terminal_needs_settlement => Path::NvmeTerminal,
    fn nvme_abandon_needs_settlement => Path::NvmeAbandon,
    fn nvme_exit_needs_settlement => Path::NvmeExit,
    fn rtl8125_revoke_needs_settlement => Path::Rtl8125Revoke,
    fn rtl8125_terminal_needs_settlement => Path::Rtl8125Terminal,
    fn rtl8125_fault_needs_settlement => Path::Rtl8125Fault,
    fn rtl8125_exit_needs_settlement => Path::Rtl8125Exit,
    fn xhci_revoke_needs_settlement => Path::XhciRevoke,
    fn xhci_terminal_needs_settlement => Path::XhciTerminal,
    fn xhci_release_needs_settlement => Path::XhciRelease,
    fn xhci_quarantine_needs_settlement => Path::XhciQuarantine,
    fn xhci_exit_needs_settlement => Path::XhciExit,
    fn i219_revoke_needs_settlement => Path::I219Revoke,
    fn i219_terminal_needs_settlement => Path::I219Terminal,
    fn i219_disable_needs_settlement => Path::I219Disable,
    fn i219_exit_needs_settlement => Path::I219Exit,
    fn e1000_disable_needs_settlement => Path::E1000Disable,
    fn e1000_exit_needs_settlement => Path::E1000Exit,
    fn virtio_failure_needs_settlement => Path::VirtioFailure,
    fn virtio_exit_needs_settlement => Path::VirtioExit,
    fn xhci_shutdown_needs_settlement => Path::XhciShutdown,
    fn xhci_qualify_needs_settlement => Path::XhciQualify,
    fn ata_failure_needs_settlement => Path::AtaFailure,
    fn udev_stop_needs_settlement => Path::UdevStop,
    fn sound_stop_needs_settlement => Path::SoundStop,
    fn hda_stop_needs_settlement => Path::HdaStop,
    fn vtd_oracle_needs_settlement => Path::VtdOracle,
    fn oracle_revoke_needs_settlement => Path::OracleRevoke,
}

#[test]
fn every_path_has_a_distinct_word() {
    for (at, path) in Path::ALL.iter().enumerate() {
        for other in &Path::ALL[at + 1..] {
            assert_ne!(path, other);
            assert_ne!(path.word(), other.word());
        }
    }
}

/// Audit #10 and Codex vtd-contain r4 item 3: under enforcement the bit is
/// cleared only after the device confirmed its stop; with no enforcement
/// it is the only fence and is always cleared; a takeover clears it only
/// after its own stop confirmed the device idle.
#[test]
fn bus_mastering_is_cleared_only_after_a_confirmed_stop_under_enforcement() {
    let settled = authorize(Path::NvmeRevoke, REQUESTER, Custody::Enforced(SETTLED)).unwrap();
    assert_eq!(settled.quiet(false, Custody::Enforced(SETTLED)), None);
    assert_eq!(
        settled
            .quiet(true, Custody::Enforced(SETTLED))
            .map(|q| q.requester()),
        Some(REQUESTER)
    );
    let never = authorize(
        Path::NvmeAbandon,
        REQUESTER,
        Custody::Enforced(Settled {
            exposed: false,
            dte_blocked: false,
            ..SETTLED
        }),
    )
    .unwrap();
    assert_eq!(never.quiet(false, Custody::Enforced(SETTLED)), None);
    assert!(never.quiet(true, Custody::Enforced(SETTLED)).is_some());
    let bare = authorize(Path::NvmeAbandon, REQUESTER, Custody::Unenforced).unwrap();
    assert!(bare.quiet(false, Custody::Unenforced).is_some());
    assert!(bare.quiet(true, Custody::Unenforced).is_some());
    let owned = Ownership {
        granted: false,
        claimed: true,
        firmware_released: true,
    };
    let takeover = takeover(TakeoverPath::BindQuiesce, REQUESTER, owned).unwrap();
    assert_eq!(takeover.quiet(false), None);
    assert!(takeover.quiet(true).is_some());
}

#[test]
fn unenforced_stop_readbacks_never_reclaim() {
    let stop = authorize(Path::AhciRetire, REQUESTER, Custody::Unenforced).unwrap();
    let (outcome, reclaim) = stop.finish(true, true, Custody::Unenforced);
    assert!(reclaim.is_none());
    assert_eq!(outcome, Outcome::StoppedDeviceReported);
    assert!(outcome.device_stopped());
    assert!(!outcome.pages_reusable());
    assert!(!outcome.isolation_restored());
}

/// The installer and shutdown share this sticky failure bit. A direct
/// device can finish with retained pages, but R4 must still be confirmed.
#[test]
fn stop_latch_requires_device_stop_and_r4_readback() {
    let run = function_body(include_str!("../contain.rs"), "run_halt");
    let (condition, _) = run.split_once("stop_incomplete();").expect("stop latch");
    assert!(condition.contains("!outcome.device_stopped()"));
    assert!(condition.contains("let r4 = authority::R4::of(halted, clear);"));
    assert!(condition.contains("|| r4 != authority::R4::Confirmed"));
    assert!(condition.contains("E1000_DRAIN_UNCONFIRMED.store(true, Ordering::Release)"));
    assert!(
        function_body(include_str!("../contain.rs"), "stops_complete")
            .contains("!E1000_DRAIN_UNCONFIRMED.load")
    );
}

#[test]
fn missing_xhci_bank_refuses_the_stop_before_access() {
    let stop = function_body(include_str!("../xhci.rs"), "contain_stop");
    let (_, branch) = stop
        .split_once("let Some(set) = crate::amdvi_hw::contain::xhci_slot(function) else {")
        .expect("look up the exact controller");
    let (missing, registered) = branch.split_once("};").unwrap();
    let (refusal, _) = missing.split_once("return;").expect("no bank fallback");
    assert!(refusal.contains("crate::contain::stop_incomplete();"));
    assert!(refusal.contains("XHCI CONTAIN STOP REFUSED reason=missing-bank"));
    assert!(refusal.contains("report_bdf(function)"));
    assert!(registered.contains("probe_state(set).stop(&token)"));
}

/// The three outcomes (owner direction 2026-12-04): only a confirmed stop
/// under a token is (i), and only (i) gives a reclaim or reports isolation
/// restored.
#[test]
fn only_a_confirmed_stop_is_stopped_and_only_it_reclaims() {
    let authorize_stop =
        || authorize(Path::AhciRevoke, REQUESTER, Custody::Enforced(SETTLED)).unwrap();
    assert_eq!(
        authorize_stop().finish(true, true, Custody::Enforced(SETTLED)),
        (Outcome::Stopped, None)
    );
    let stop = || authorize_stop().for_set(0x1000);
    let (end, reclaim) = stop().finish(true, true, Custody::Enforced(SETTLED));
    assert_eq!(end, Outcome::Stopped);
    assert!(reclaim.unwrap().releases(REQUESTER, 0x1000));
    let receipt = || {
        stop()
            .finish(true, true, Custody::Enforced(SETTLED))
            .1
            .unwrap()
    };
    assert!(!receipt().releases(REQUESTER, 0x2000));
    assert!(!receipt().releases(REQUESTER ^ 1, 0x1000));
    // The bit is the stop's own last step; settlement does not rest on it.
    assert_eq!(
        stop().finish(true, false, Custody::Enforced(SETTLED)).0,
        Outcome::Stopped
    );
    for clear in [false, true] {
        let (end, reclaim) = stop().finish(false, clear, Custody::Enforced(SETTLED));
        assert_eq!(end, Outcome::Blocked);
        assert_eq!(reclaim, None);
    }
    let bare = || authorize(Path::AhciExit, REQUESTER, Custody::Unenforced).unwrap();
    for (idle, clear) in [(false, false), (false, true), (true, false)] {
        assert_eq!(
            bare().finish(idle, clear, Custody::Unenforced),
            (Outcome::StopUnconfirmed, None)
        );
    }
    for end in [
        Outcome::Stopped,
        Outcome::Blocked,
        Outcome::Lost,
        Outcome::StoppedDeviceReported,
        Outcome::StopUnconfirmed,
    ] {
        assert_eq!(end.pages_reusable(), end == Outcome::Stopped);
        assert_eq!(end.isolation_restored(), end == Outcome::Stopped);
        assert_eq!(Outcome::from_code(end.code()), end);
    }
    assert_eq!(Outcome::from_code(0), Outcome::Lost);
}

/// `outcome` agrees with what a token would give, and gives (iii) where no
/// token would be given.
#[test]
fn the_report_without_a_token_matches_the_token() {
    assert_eq!(outcome(SETTLED, true), Outcome::Stopped);
    assert_eq!(outcome(SETTLED, false), Outcome::Blocked);
    for settled in UNSETTLED {
        assert_eq!(outcome(settled, true), Outcome::Lost);
        assert!(!may_stop(settled));
    }
}

/// A takeover is a separate permission: never for a function given DMA in
/// this boot, never without the claim, never while firmware owns it.
#[test]
fn a_takeover_needs_ownership_and_no_grant() {
    let owned = Ownership {
        granted: false,
        claimed: true,
        firmware_released: true,
    };
    for path in [
        TakeoverPath::BindQuiesce,
        TakeoverPath::NvmeHandoff,
        TakeoverPath::Rtl8125Attach,
        TakeoverPath::VirtioHandoff,
    ] {
        let given = takeover(path, REQUESTER, owned).expect("owned");
        assert_eq!((given.path(), given.requester()), (path, REQUESTER));
        for refused in [
            Ownership {
                granted: true,
                ..owned
            },
            Ownership {
                claimed: false,
                ..owned
            },
            Ownership {
                firmware_released: false,
                ..owned
            },
        ] {
            assert_eq!(takeover(path, REQUESTER, refused), None, "{refused:?}");
        }
    }
}

/// The kernel binary's source files: every file under src/ that is not a
/// library module (src/lib.rs's `mod` lines) or inside one.
fn binary_sources() -> std::vec::Vec<(std::string::String, std::string::String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let lib = std::fs::read_to_string(root.join("lib.rs")).unwrap();
    let library: std::vec::Vec<&str> = lib
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            line.strip_prefix("pub mod ")
                .or_else(|| line.strip_prefix("mod "))
                .and_then(|rest| rest.strip_suffix(';'))
        })
        .collect();
    let mut files = std::vec::Vec::new();
    let mut pending = std::vec![root.clone()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            let relative = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let first = relative.split('/').next().unwrap();
            let stem = first.strip_suffix(".rs").unwrap_or(first);
            if library.contains(&stem) || relative == "lib.rs" {
                continue;
            }
            if path.is_dir() {
                pending.push(path);
            } else if relative.ends_with(".rs") {
                files.push((relative, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    files
}

/// The enclosing function of byte offset `at` in `text`.
fn enclosing(text: &str, at: usize) -> &str {
    let before = &text[..at];
    let start = before.rfind("fn ").map_or(0, |i| i + 3);
    let name = &text[start..];
    &name[..name.find(['(', '<']).unwrap_or(0)]
}

/// The structure the one stop authority rests on, read from the kernel's
/// source (lane generic-contain-consolidate-20261204): a token is minted
/// only by the containment facade and the #116 oracle's revocation;
/// every stop path is used by the kernel; and Bus Master Enable is cleared
/// outside the token only at pre-grant takeovers of functions this boot
/// never gave DMA, each named here with its reason. A new clear anywhere
/// else fails this test. At 6cb1e9d0 no token existed (does not compile
/// there).
#[test]
fn only_the_facade_mints_and_every_other_bus_master_clear_is_a_takeover() {
    let files = binary_sources();
    for (name, text) in &files {
        let minted = text.matches("authority::authorize(").count();
        match name.as_str() {
            "contain.rs" => assert_eq!(minted, 1, "containment facade alone"),
            "amdvi_hw.rs" => assert_eq!(minted, 1, "the oracle's revocation alone"),
            _ => assert_eq!(minted, 0, "{name} mints a stop token"),
        }
    }
    for path in Path::ALL {
        let variant = std::format!("{path:?}");
        let used = files.iter().any(|(name, text)| {
            name != "contain.rs" && text.contains(&std::format!("Path::{variant}"))
                || name == "contain.rs" && text.contains(&std::format!("Path::{variant})"))
                || name == "contain.rs" && text.contains(&std::format!("=> Path::{variant},"))
        });
        assert!(used, "{variant} is never used by the kernel");
    }
    // (file, enclosing function): each a pre-grant takeover or the stop
    // authority's own write.
    let allowed: &[(&str, &str, &str)] = &[
        ("pci.rs", "clear_bus_master", "the token's write"),
        (
            "pci.rs",
            "disable_memory_decode",
            "decode off after the bit",
        ),
        ("contain.rs", "run_halt", "the token's Quiet"),
        ("nvme.rs", "disable_before_probe", "Takeover::quiet"),
        (
            "ahci.rs",
            "controller",
            "census: firmware-left, never armed",
        ),
        (
            "ahci_block.rs",
            "controller",
            "probe takeover before any grant",
        ),
        (
            "amdvi_hw.rs",
            "close_inherited_masters_on_refusal",
            "refused oracle boot",
        ),
        ("amdvi_hw/contain.rs", "take", "take before the grant"),
        ("vtd_contain.rs", "take", "take before the grant"),
        ("bind.rs", "clear", "bind quiesce of an unbound master"),
        ("e1000.rs", "stop_inherited", "firmware queues before arm"),
        (
            "virtio_blk_pci.rs",
            "probe_function",
            "after the claim, before arm",
        ),
        ("virtio_sound.rs", "discover", "before arm"),
        ("syscalls/udev.rs", "open", "before the arm"),
        (
            "vtd_hw.rs",
            "clear_bme",
            "inherited masters before publication",
        ),
        ("xhci.rs", "bus_master_off", "takeover and handoff helpers"),
        (
            "xhci.rs",
            "clear_bus_master",
            "Stopper: xhci_quiesce::unbound",
        ),
    ];
    for (name, text) in &files {
        for needle in ["disable_dma(", "clear_bus_master(", "bus_master_off("] {
            for (at, _) in text.match_indices(needle) {
                let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
                let line = text[line_start..].lines().next().unwrap().trim_start();
                if line.starts_with("//") || line.starts_with("fn ") || line.starts_with("pub fn ")
                {
                    continue;
                }
                let function = enclosing(text, at);
                assert!(
                    allowed.iter().any(|(f, g, _)| f == name && *g == function),
                    "{name}: {function} clears Bus Master Enable outside the token"
                );
            }
        }
    }
}

/// Audit #5: after a terminal transition the boot reports `cont=lost`,
/// never the backend's name. At 6cb1e9d0 the report read `unit_up()` alone
/// (`Unit` does not exist there).
/// Steward ruling 2026-12-05 on outcome (iii), condition 3: once the unit
/// is lost, no page ever granted behind it is reused, also one released
/// with a reclaim before the loss. Fails at 88062b62 (no such rule: a
/// reclaimed NVMe set was reusable whatever the unit).
#[test]
fn every_page_ever_granted_behind_a_lost_unit_stays_quarantined() {
    assert!(may_reuse(false, false, Unit::Lost));
    assert!(may_reuse(true, true, Unit::Holding));
    assert!(!may_reuse(true, false, Unit::Holding));
    assert!(!may_reuse(true, true, Unit::Lost));
    assert!(!may_reuse(true, false, Unit::Lost));
    assert!(may_reuse(true, true, Unit::Failed));
}

#[test]
fn a_lost_unit_is_never_reported_as_holding() {
    assert_eq!(unit(true, true).word("amd-vi"), "amd-vi");
    assert_eq!(unit(true, false), Unit::Lost);
    assert_eq!(unit(true, false).word("amd-vi"), "lost");
    assert_eq!(unit(false, true).word("vt-d"), "failed");
}

/// Codex review r1 #1: the terminal transition still attempts R3 on every
/// live grant (before, AMD-Vi's `block_retired` returned on the terminal
/// latch and left the grant's DTE translated). A lost unit gets the block
/// in memory only; a fatal path touches no unit. Does not compile at
/// 8f187308 (no `r3_attempt`).
#[test]
fn the_terminal_transition_still_attempts_r3_on_every_live_grant() {
    assert_eq!(
        r3_attempt(true, false, false),
        R3Attempt::WriteAndInvalidate
    );
    assert_eq!(
        r3_attempt(false, false, false),
        R3Attempt::WriteAndInvalidate
    );
    assert_eq!(r3_attempt(true, true, false), R3Attempt::WriteOnly);
    assert_eq!(r3_attempt(true, false, true), R3Attempt::Nothing);
    // The AMD-Vi block takes this answer, and nothing else stops it early.
    let files = binary_sources();
    let text = &files
        .iter()
        .find(|(name, _)| name == "amdvi_hw/contain.rs")
        .unwrap()
        .1;
    let start = text.find("fn block_retired()").unwrap();
    let body = &text[start..start + text[start..].find("\n}\n").unwrap()];
    assert!(
        body.contains("r3_attempt("),
        "block_retired asks r3_attempt"
    );
    assert!(!body.contains("op.terminal ||"), "no terminal early return");
}

/// Codex review r1 #1: a block written but not confirmed is recorded as
/// such, never as blocked or withdrawn, and the refusal line carries what
/// R3 left. Does not compile at 8f187308.
#[test]
fn an_unconfirmed_block_is_never_recorded_as_blocked() {
    assert_eq!(Translation::of(true, true, true), Translation::Confirmed);
    assert_eq!(
        Translation::of(true, true, false),
        Translation::BlockedUnconfirmed
    );
    assert_eq!(
        Translation::of(true, false, false),
        Translation::LeftTranslated
    );
    assert_eq!(
        Translation::of(false, false, false),
        Translation::NeverExposed
    );
    let mut line = std::string::String::new();
    write_refusal(
        &mut line,
        (0, 7, 0),
        Path::AhciTerminal,
        Outcome::Lost,
        Translation::of(true, true, false),
    )
    .unwrap();
    assert_eq!(
        line,
        "DMA STOP REFUSED pci=00:07.0 path=ahci-terminal outcome=containment-unconfirmed r4=none isolation=not-restored r3=blocked-unconfirmed\n"
    );
}

/// The body of `function` in `text`, braces matched from its first `{`.
fn function_body<'a>(text: &'a str, function: &str) -> &'a str {
    let start = text
        .find(&std::format!("fn {function}("))
        .unwrap_or_else(|| panic!("no fn {function}"));
    let open = start + text[start..].find('{').unwrap();
    let mut depth = 0usize;
    for (offset, byte) in text[open..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open..open + offset + 1];
                }
            }
            _ => {}
        }
    }
    panic!("fn {function} is not closed")
}

/// The R4 paths whose callers write device registers (Codex review r1: the
/// per-path stop mutants exercise token minting only, so a caller that
/// writes before it asks slipped past them). (file, function, the stop
/// writes that must come after the authority's request.)
const ORDERED_STOPS: &[(&str, &str, &[&str])] = &[
    (
        "ahci_block.rs",
        "retire_for_link",
        &["stop_engine(", "stop_fis(", "engine_stop("],
    ),
    (
        "ahci_block.rs",
        "retire_port",
        &["stop_engine(", "stop_fis(", "engine_stop("],
    ),
    ("ahci_block.rs", "probe_end", &["release("]),
    // Codex review r2 (b): a candidate port's engines stop only inside the
    // port permission's runner.
    ("ahci_block.rs", "release_candidate", &["release("]),
    (
        "ahci_block.rs",
        "withdraw_port",
        &["stop_engine(", "stop_fis("],
    ),
    ("ahci_block.rs", "reset", &["stop_engine(", "stop_fis("]),
    // The keyboard runtime's shutdown: no controller write (the interrupt
    // masks, then USBCMD.RUN) before XhciShutdown is asked for.
    ("xhci_keyboard.rs", "stop_step", &["write32("]),
];

/// Codex review r1 #2 and #3: on each R4 path named in [`ORDERED_STOPS`],
/// the stop authority is asked (`contain::stop(` or `contain::fence(`), or
/// its token run (`contain::run(`), before any device stop write. A write moved before the request fails
/// here. Fails at 8f187308 (`retire_for_link` cleared PxCMD.ST first,
/// `retire_port` and `probe_end` did not exist, and the xHCI runtime's
/// `stop_step` cleared USBCMD.RUN a phase before it asked).
#[test]
fn no_device_stop_write_precedes_the_authority_on_an_r4_path() {
    let files = binary_sources();
    for (file, function, writes) in ORDERED_STOPS {
        let text = &files
            .iter()
            .find(|(name, _)| name == file)
            .unwrap_or_else(|| panic!("no {file}"))
            .1;
        let body = function_body(text, function);
        // A path that writes nothing itself (`retire_for_link` now hands
        // the whole stop to `retire_port`) has nothing to order.
        let Some((write, at)) = writes
            .iter()
            .filter_map(|write| body.find(write).map(|at| (write, at)))
            .min_by_key(|(_, at)| *at)
        else {
            continue;
        };
        let request = [
            "contain::stop(",
            "contain::fence(",
            "contain::run(",
            "contain::run_port(",
        ]
        .iter()
        .filter_map(|needle| body.find(needle))
        .min();
        assert!(
            request.is_some_and(|request| request < at),
            "{file} {function}: {write} before the stop authority"
        );
    }
}

/// Codex review r1 #4, read from the source: the q35 VT-d fixture reports
/// its EDU's custody to `contain::stop`, its own `clear_bme` skips the EDU
/// once published, and its only stop of the EDU (`close_edu`) runs after
/// the context is withdrawn and confirmed. Fails at 8f187308 (no custody,
/// a stop at the denial, and a direct clear at the close).
#[test]
fn the_fixture_stops_its_armed_edu_only_through_the_token() {
    let files = binary_sources();
    let text = |name: &str| {
        &files
            .iter()
            .find(|(file, _)| file == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .1
    };
    assert!(function_body(text("contain.rs"), "stop").contains("vtd_hw::custody("));
    let fixture = text("vtd_hw.rs");
    assert!(function_body(fixture, "clear_bme").contains("held("));
    let run = function_body(fixture, "run");
    assert_eq!(
        run.matches("contain::fence(").count(),
        0,
        "run fences nothing"
    );
    let withdrawn = run.find("withdraw_edu()").expect("withdrawal");
    let close = run.find("close_edu(").expect("close_edu");
    assert!(withdrawn < close, "close only after the withdrawal");
    let withdraw = function_body(fixture, "withdraw_edu");
    assert!(
        withdraw
            .find("set_custody(vtd::FixtureContext::Withdrawn)")
            .unwrap()
            > withdraw.find("invalidate(").unwrap()
    );
    let end = function_body(fixture, "enforce_test");
    assert!(end.find("close_edu(").unwrap() < end.find("clear_bme(").unwrap());
    // Codex review r2 (d): the error path withdraws before it asks, and the
    // close always asks the authority (no early return on a clear bit).
    assert!(end.find("withdraw_edu()").unwrap() < end.find("close_edu(").unwrap());
    let close_body = function_body(fixture, "close_edu");
    assert!(!close_body.contains("!pci::bus_master(EDU)"));
    assert!(close_body.contains("contain::stop("));
}

/// Codex review r1 #5: a confirmed R3 and a failed device stop is owner
/// outcome (ii), "blocked, outstanding activity unresolved"
/// (`Outcome::Blocked`), and its line says so on its own: `r3=confirmed
/// r4=attempted-unconfirmed` with the step that failed, apart from (i)
/// (`r4=confirmed`) and (iii) (`DMA STOP REFUSED ... r4=none`). Does not
/// compile at 8f187308 (the line carried neither field).
#[test]
fn outcome_two_names_the_confirmed_block_and_the_unconfirmed_stop() {
    let stop = authorize(Path::AhciExit, 0x0038, Custody::Enforced(SETTLED)).unwrap();
    let translation = stop.translation();
    let quiet = stop.quiet(false, Custody::Enforced(SETTLED));
    assert!(quiet.is_none(), "no clear before a confirmed stop");
    let (outcome, reclaim) = stop.finish(false, false, Custody::Enforced(SETTLED));
    assert_eq!((outcome, reclaim), (Outcome::Blocked, None));
    let line = |outcome, clear, translation, r4| {
        let mut line = std::string::String::new();
        write_stop(
            &mut line,
            (0, 7, 0),
            Path::AhciExit,
            outcome,
            clear,
            translation,
            r4,
        )
        .unwrap();
        line
    };
    assert_eq!(
        line(outcome, false, translation, R4::of(Some(false), false)),
        "DMA STOP pci=00:07.0 path=ahci-exit outcome=blocked-unresolved bme=on isolation=not-restored r3=confirmed r4=attempted-unconfirmed step=device-stop\n"
    );
    assert_eq!(
        line(
            Outcome::Stopped,
            true,
            translation,
            R4::of(Some(true), true)
        ),
        "DMA STOP pci=00:07.0 path=ahci-exit outcome=stopped-settled bme=clear isolation=restored r3=confirmed r4=confirmed\n"
    );
    assert_eq!(
        R4::of(None, false),
        R4::AttemptedUnconfirmed(R4Step::DeviceReleased)
    );
    assert_eq!(
        R4::of(Some(true), false),
        R4::AttemptedUnconfirmed(R4Step::BusMasterReadback)
    );
    // No enforcement: no unit, so no r3 and no isolation claim.
    assert_eq!(
        line(
            Outcome::StoppedDeviceReported,
            true,
            None,
            R4::of(Some(true), true)
        ),
        "DMA STOP pci=00:07.0 path=ahci-exit outcome=stopped-device-reported bme=clear r4=confirmed\n"
    );
}

/// Codex review r2 (a), read from the source: the AMD-Vi operator takes
/// an overflow through the one classification (`lifecycle::log_loss`),
/// never as a lost unit, and admits a grant only through
/// `lifecycle::grant_admitted`; the NVMe sets and the xHCI scratchpads are
/// reused only through `may_reuse` (steward ruling 2026-12-05 on outcome
/// (iii), conditions 3 and 4). Fails at 88062b62 (`note_loss` set
/// `lost = Some("event-log-overflow")`).
#[test]
fn an_overflow_is_not_a_lost_unit_and_a_lost_unit_retires_its_pages() {
    let files = binary_sources();
    let text = |name: &str| {
        &files
            .iter()
            .find(|(file, _)| file == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .1
    };
    let amd = text("amdvi_hw/contain.rs");
    let note = function_body(amd, "note_loss");
    assert!(note.contains("lifecycle::log_loss("));
    assert!(!note.contains("Some(\"event-log-overflow\")"));
    assert!(function_body(amd, "expose").contains("lifecycle::grant_admitted("));
    assert!(function_body(text("nvme.rs"), "probe_at").contains("authority::may_reuse("));
    assert!(
        function_body(text("xhci.rs"), "prepare_scratchpads").contains("self.check_dma_custody()?")
    );
    let custody = function_body(text("xhci.rs"), "check_dma_custody");
    assert!(custody.contains("crate::contain::unit() != authority::Unit::Holding"));
    assert!(custody.contains("crate::contain::xhci_recovery_blocked("));
}

/// Codex review r2 (c): a token is re-checked at each use. R3 confirmed at
/// issue and the unit lost before the stop's next phase: no Bus Master
/// Enable clear, no settlement, no reclaim, whatever the device says; the
/// end is (iii). Does not compile at 88062b62 (`quiet` and `finish` took no
/// custody at use).
#[test]
fn a_token_whose_unit_was_lost_after_issue_settles_nothing() {
    let stop = authorize(Path::XhciShutdown, REQUESTER, Custody::Enforced(SETTLED)).unwrap();
    let lost = Custody::Enforced(Settled {
        unit_usable: false,
        ..SETTLED
    });
    assert!(stop.holds(Custody::Enforced(SETTLED)));
    assert!(!stop.holds(lost));
    assert!(!stop.holds(Custody::Unenforced));
    assert_eq!(stop.quiet(true, lost), None);
    assert_eq!(stop.finish(true, true, lost), (Outcome::Lost, None));
    let bare = authorize(Path::XhciShutdown, REQUESTER, Custody::Unenforced).unwrap();
    assert!(bare.holds(lost));
}

/// Codex review r2 (c), read from the source: the one R4 runner asks for
/// the custody again after the device's stop and hands it to both later
/// steps of the token.
#[test]
fn the_runner_rechecks_custody_after_the_halt() {
    let files = binary_sources();
    let text = &files
        .iter()
        .find(|(name, _)| name == "contain.rs")
        .expect("contain.rs")
        .1;
    let body = function_body(text, "run_halt");
    let halt = body.find("halt()").expect("halt");
    let now = body.find("custody_now(").expect("custody at use");
    assert!(halt < now);
    assert!(body.contains(".quiet(idle, now)"));
    assert!(body.contains("now)"));
}

/// Codex review r2 (b): a candidate port is stopped only under live custody
/// (the unit usable, the controller's surface exposed) and on its own set;
/// the next port runs only on a device-confirmed stop under custody that
/// still holds. Does not compile at 88062b62 (`release_candidate` ran under
/// a permit that checked only the set).
#[test]
fn a_candidate_port_stops_only_under_live_custody_on_its_own_set() {
    let live = Custody::Enforced(Settled {
        exposed: true,
        unit_usable: true,
        dte_blocked: false,
    });
    let lost = Custody::Enforced(Settled {
        exposed: true,
        unit_usable: false,
        dte_blocked: false,
    });
    let unexposed = Custody::Enforced(Settled {
        exposed: false,
        unit_usable: true,
        dte_blocked: false,
    });
    assert!(port_stop(REQUESTER, live, true).is_some());
    assert!(port_stop(REQUESTER, live, false).is_none());
    assert!(port_stop(REQUESTER, lost, true).is_none());
    assert!(port_stop(REQUESTER, unexposed, true).is_none());
    assert!(port_stop(REQUESTER, Custody::Unenforced, true).is_none());
    assert!(port_stop(REQUESTER, live, true).unwrap().finish(true, live));
    assert!(
        !port_stop(REQUESTER, live, true)
            .unwrap()
            .finish(false, live)
    );
    assert!(!port_stop(REQUESTER, live, true).unwrap().finish(true, lost));
}

/// Codex review r2 (e), read from the source: the failed-stage record reads
/// the bit back after the fence, and a candidate port is recorded released
/// only through `release_recorded`. Fails at 88062b62 (a literal "bus
/// mastering off" and an unconditional RELEASED).
#[test]
fn ahci_records_follow_the_readback() {
    let files = binary_sources();
    let text = &files
        .iter()
        .find(|(name, _)| name == "ahci_block.rs")
        .expect("ahci_block.rs")
        .1;
    let failed = function_body(text, "stage_failed");
    assert!(failed.contains("fence_record(pci::bus_master(function))"));
    assert!(!failed.contains("\": bus mastering off,"));
    let release = function_body(text, "release_candidate");
    assert!(release.contains("release_recorded("));
}

/// Codex review r3, condition 2 made structural: once the unit behind a
/// function is unusable (lost, or the operator ended terminally) nothing
/// touches the device, whatever was granted or blocked before; without
/// enforcement nothing is at stake. Does not compile at 3a7a253c (no
/// `touch_allowed`).
#[test]
fn no_device_is_touched_once_its_unit_is_unusable() {
    assert!(touch_allowed(Custody::Unenforced));
    assert!(touch_allowed(Custody::Enforced(SETTLED)));
    for exposed in [false, true] {
        for dte_blocked in [false, true] {
            assert!(!touch_allowed(Custody::Enforced(Settled {
                exposed,
                unit_usable: false,
                dte_blocked,
            })));
        }
    }
}

/// The functions enclosing each occurrence of `needle` in `text`, sorted
/// and deduplicated.
fn writers_of(text: &str, needle: &str) -> std::vec::Vec<std::string::String> {
    let mut names: std::vec::Vec<std::string::String> = text
        .match_indices(needle)
        .map(|(at, _)| {
            let start = text[..at].rfind("fn ").expect("enclosing fn") + 3;
            text[start..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect()
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Codex review r3, condition 2 made structural, read from the source:
/// every contained driver's register store goes through `device_mmio`,
/// whose every access asks `contain::device_touch_allowed`; the one
/// configuration writer asks it before its port write; and the only other
/// volatile stores in those files are to memory (descriptors, rings,
/// contexts, the IOMMU's own tables and registers, the LAPIC's EOI). A new
/// register store written any other way fails here. Fails at 3a7a253c (the
/// helpers stored directly).
#[test]
fn no_contained_driver_touches_a_register_except_through_the_gate() {
    let files = binary_sources();
    let text = |name: &str| {
        &files
            .iter()
            .find(|(file, _)| file == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .1
    };
    let gate = text("device_mmio.rs");
    for helper in [
        "write32",
        "write64",
        "write16",
        "write8",
        "read32_touching",
        "read64_touching",
    ] {
        let body = function_body(gate, helper);
        let asked = body.find("if !device_touch_allowed(function) {").unwrap();
        let access = body.find("_volatile(").unwrap();
        assert!(asked < access, "{helper} accesses before the gate");
    }
    let touch = function_body(text("contain.rs"), "device_touch_allowed");
    assert!(touch.contains("authority::touch_allowed(touch_custody(function))"));
    let port = function_body(text("pci.rs"), "write");
    let asked = port
        .find("crate::contain::device_touch_allowed(write.function)")
        .unwrap();
    // Spelled apart: dma_policy's port-output tripwire reads this file.
    assert!(asked < port.find(concat!("out", "l(DATA")).unwrap());
    // Volatile stores per contained file: only these functions, all of
    // them to memory the kernel owns or to the IOMMU and LAPIC.
    let memory: &[(&str, &[&str])] = &[
        ("ahci_block.rs", &["issue", "zero"]),
        ("ahci.rs", &["identify"]),
        ("nvme.rs", &["execute", "zero"]),
        ("hda.rs", &["command", "initialize"]),
        (
            "xhci.rs",
            &[
                "address_console",
                "control_in",
                "finish_retirement",
                "prepare_scratchpads",
                "start_with_port_policy",
                "write_trb",
                "zero",
            ],
        ),
        ("xhci_events.rs", &["write_segment_table"]),
        ("xhci_display.rs", &[]),
        (
            "xhci_portable.rs",
            &[
                "address",
                "keyboard_control_none",
                "portable_control_in",
                "portable_disable_slot",
            ],
        ),
        (
            "xhci_inputs.rs",
            &["configure_device", "post_inputs", "set_leds"],
        ),
        // Slot-only Configure Endpoint writes the existing DMA input
        // context. Hub port power and reset are EP0 requests, never MMIO.
        ("xhci_hub.rs", &["scan_hub"]),
        ("xhci_interrupt.rs", &["lapic_write"]),
        ("xhci_console_hub.rs", &["console_scan_hub"]),
        (
            "xhci_iso_out.rs",
            &["abandon_unpublished", "control_out", "post"],
        ),
        ("xhci_keyboard.rs", &["configure_endpoint", "control_none"]),
        ("xhci_keyboard_recovery.rs", &["progress", "read_control"]),
        ("xhci_discovery.rs", &["local_step", "next_interface"]),
        ("xhci_local.rs", &["configure", "leds"]),
        ("rtl8125_device.rs", &["put32", "put64"]),
        (
            "i219_device.rs",
            &["arm_flush", "probe", "recycle", "set_status_word"],
        ),
        ("vtd_hw.rs", &["bytes", "w32", "w64", "word"]),
        (
            "amdvi_hw.rs",
            &[
                "pattern_page",
                "set_slot",
                "submit",
                "wait",
                "write",
                "write32",
                "write_dte",
                "write_irte",
            ],
        ),
        // The upstream bridge's ACS, before any grant (not a target).
        ("amdvi_hw/contain.rs", &["enable_peer_redirect"]),
        ("pci.rs", &[]),
    ];
    for (file, allowed) in memory {
        assert_eq!(
            writers_of(text(file), "write_volatile"),
            allowed
                .iter()
                .map(|s| std::string::String::from(*s))
                .collect::<std::vec::Vec<_>>(),
            "{file}: a volatile store outside the memory writers"
        );
        if *file != "pci.rs" {
            assert!(!text(file).contains("asm!(\"out"), "{file}: port output");
        }
    }
    // Each contained driver's register writer goes through the gate (the
    // scan above leaves it no other way to store).
    for (file, call) in [
        (
            "ahci_block.rs",
            "crate::device_mmio::write32(self.function,",
        ),
        ("ahci.rs", "crate::device_mmio::write32(self.function,"),
        ("nvme.rs", "crate::device_mmio::write32(self.identity.pci,"),
        ("hda.rs", "device_mmio::write8(self.function,"),
        ("hda.rs", "device_mmio::write16(self.function,"),
        ("hda.rs", "device_mmio::write32(self.function,"),
        ("xhci.rs", "crate::device_mmio::write32(self.function,"),
        ("xhci.rs", "crate::device_mmio::write8(self.function,"),
        (
            "xhci_events.rs",
            "crate::device_mmio::write32(self.function,",
        ),
        ("xhci_interrupt.rs", "crate::device_mmio::write32(function,"),
        (
            "rtl8125_device.rs",
            "crate::device_mmio::write32(self.function,",
        ),
        (
            "i219_device.rs",
            "crate::device_mmio::write32(self.function,",
        ),
        (
            "i219_device.rs",
            "crate::device_mmio::read32_touching(self.function,",
        ),
        ("vtd_hw.rs", "crate::device_mmio::read64_touching(EDU,"),
        ("amdvi_hw.rs", "crate::device_mmio::write64(self.0,"),
    ] {
        assert!(text(file).contains(call), "{file}: {call}");
    }
}

/// Codex review r3 #1, read from the source: on both backends the check
/// asks `check_reads_again` with the unit's usability after the fault
/// drain, before its follow-up `read_raw`. Fails at 3a7a253c (the read
/// was decided on `facts.completed` alone).
#[test]
fn the_check_decides_on_the_unit_before_its_follow_up_read() {
    let files = binary_sources();
    let text = |name: &str| {
        &files
            .iter()
            .find(|(file, _)| file == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .1
    };
    for file in ["amdvi_hw/contain.rs", "vtd_contain.rs"] {
        let check = function_body(text(file), "run_check");
        let decided = check
            .find("if lifecycle::check_reads_again(facts.completed, usable()) {")
            .unwrap_or_else(|| panic!("{file}: no decision"));
        let again = check
            .find("let again = crate::ahci_block::read_raw(0, 1, None);")
            .unwrap_or_else(|| panic!("{file}: no follow-up"));
        assert!(decided < again, "{file}");
        assert!(!check.contains("if facts.completed {"), "{file}");
    }
}

/// Codex review r3 #2, read from the source: the operator's R1 of the
/// xHCI runtime closes the interrupt route in configuration space only
/// when `interrupt_teardown` says the device may be touched. Fails at
/// 3a7a253c (the route was closed on every R1, the terminal's included).
#[test]
fn the_xhci_close_asks_the_gate_before_any_interrupt_write() {
    let files = binary_sources();
    let keyboard = &files
        .iter()
        .find(|(file, _)| file == "xhci_keyboard.rs")
        .expect("xhci_keyboard.rs")
        .1;
    let close = function_body(keyboard, "quarantine_for_operator");
    let decided = close
        .find("interrupt_teardown(crate::contain::device_touch_allowed(")
        .expect("decision");
    let guarded = close
        .find("if teardown == Teardown::Device")
        .expect("guard");
    let write = close.find("route.close()").expect("close");
    assert!(decided < guarded && guarded < write);
}

/// Codex review r3 #3, read from the source: the q35 error path reads the
/// EDU only when `fixture_reads_device` allows it, and the withdrawal's
/// word comes from `invalidation_word`. Fails at 3a7a253c (the command
/// register was read whatever the withdrawal showed, and every failure
/// was `timeout`).
#[test]
fn the_q35_error_path_reads_the_edu_only_after_a_confirmed_withdrawal() {
    let files = binary_sources();
    let hw = &files
        .iter()
        .find(|(file, _)| file == "vtd_hw.rs")
        .expect("vtd_hw.rs")
        .1;
    let test = function_body(hw, "enforce_test");
    let decided = test
        .find("vtd::fixture_reads_device(vtd::fixture_step(context()))")
        .expect("decision");
    assert!(decided < test.find("edu.idle()").expect("read"));
    let withdraw = function_body(hw, "withdraw_edu");
    assert!(withdraw.contains("return vtd::invalidation_word(error);"));
    assert!(!withdraw.contains("\"timeout\""));
}

/// Codex review r3, (e) wording, read from the source: the candidate's
/// NOT-RELEASED record takes its words from what the stop did. Fails at
/// 3a7a253c (`bases=on-own-set` was printed after a confirmed stop too).
#[test]
fn the_candidate_record_follows_the_stop_not_the_custody_alone() {
    let files = binary_sources();
    let ahci = &files
        .iter()
        .find(|(file, _)| file == "ahci_block.rs")
        .expect("ahci_block.rs")
        .1;
    let release = function_body(ahci, "release_candidate");
    assert!(release.contains("rules::not_released_words(halted)"));
    assert!(!release.contains("stop=unconfirmed bases=on-own-set"));
}

/// The whole xHCI surface is exposed from the grant, even if no
/// scratchpad is installed. Both restart paths select memory before
/// clearing any page. The enforced branch needs a matching receipt and
/// rechecks the block before deferred writes and republish.
#[test]
fn xhci_checks_set_custody_before_reconstructing_pages() {
    let files = binary_sources();
    let text = |name: &str| {
        &files
            .iter()
            .find(|(file, _)| file == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .1
    };
    let xhci = text("xhci.rs");
    let contain = function_body(xhci, "contain");
    let latched = contain
        .find("controller.dma_granted = true;")
        .expect("latch");
    // The complete set is retained, including an exposed but unused pool.
    assert!(contain.contains("controller.scratchpads as usize"));
    assert!(contain.contains("controller.polled_console"));
    assert!(latched < contain.find("crate::contain::expose(").expect("expose"));
    let select = function_body(xhci, "begin_dma_generation");
    assert!(select.contains("self.recovery_reclaim.take()"));
    assert!(select.contains("let set = reserve_set(self.polled_console)?;"));
    let start = function_body(xhci, "start_with_port_policy");
    assert!(
        start.find("self.begin_dma_generation(false)?").unwrap()
            < start.find("self.prepare_scratchpads(").unwrap()
    );
    let recovery = text("xhci_keyboard_recovery.rs");
    assert!(
        recovery.find("r.controller.check_dma_custody()?").unwrap()
            < recovery
                .find("let memory = c.begin_dma_generation(true)?")
                .unwrap()
    );
    let clear = recovery.find("Step::Clear(index) =>").unwrap();
    let clear_step = recovery[clear..]
        .split("Step::Scratch(index) =>")
        .next()
        .unwrap();
    assert!(clear_step.contains("pages(r.controller.set())"));
    assert!(clear_step.contains(".clear();"));
    assert!(
        recovery
            .find("let memory = c.begin_dma_generation(true)?")
            .unwrap()
            < clear
    );
}

/// Codex review r3, quarantine audit note C, read from the source: every
/// grant passes `pages_in_image` before it is mapped: the contain facade's
/// `expose` and `arm_named` (every contained driver on both backends),
/// the #116 sessions' sets and the q35 fixture's pages. Fails at 3a7a253c
/// (no such check; the static-buffer argument held by construction only).
#[test]
fn every_grant_is_checked_inside_the_kernel_image_before_it_is_mapped() {
    let files = binary_sources();
    let text = |name: &str| {
        &files
            .iter()
            .find(|(file, _)| file == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .1
    };
    let contain = text("contain.rs");
    for (function, dispatch) in [
        ("expose_result", "vtd::expose("),
        ("arm_named", "vtd::arm_named("),
    ] {
        let body = function_body(contain, function);
        let checked = body
            .find("if refuse_outside_image(function, pages) {")
            .unwrap_or_else(|| panic!("{function}: no check"));
        let dispatched = body.find(dispatch).unwrap();
        assert!(checked < dispatched, "{function}");
    }
    assert!(
        function_body(contain, "refuse_outside_image")
            .contains("pages_in_image(pages.iter().map(|&(page, _)| page))")
    );
    assert_eq!(
        text("amdvi_hw.rs")
            .matches("crate::contain::pages_in_image(")
            .count(),
        2
    );
    let fixture = text("vtd_hw.rs");
    let checked = fixture
        .find("if !crate::contain::pages_in_image(pages) {")
        .unwrap();
    assert!(
        checked
            < fixture
                .find("crate::dma::retain(\"vtd-edu\", 0, &pages);")
                .unwrap()
    );
}
