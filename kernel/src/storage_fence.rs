//! Whether this boot's block device is fenced against the effects of an
//! earlier generation's commands (docs/STORAGE-STALE-WRITE-FENCE.md).
//!
//! A machine reset retires nothing by itself. A backend that reported a
//! write failed, or held it across the reset, may still apply it later; F3's
//! ghost-write case shows the bytes landing in the active image after the
//! successor was serving. No software check on this side of the controller
//! can exclude that, so the owner's rule (2026-10-17, decision (b)) is: a
//! successor whose predecessor did not end cleanly is refused writable
//! recovery unless a fence is established. This module only classifies;
//! the file server applies the rule, because only its recovery ledger
//! knows how the predecessor ended.
//!
//! A declaration is an input to assessment, not evidence of retirement.
//! NVMe's disable handshake establishes a controller transition; it does
//! not establish the backing service's command retirement. In particular,
//! an NVMe presentation may be backed by NBD with a retained write. PCI
//! identity and the `controller` word cannot distinguish that case.
//! Only the installed AHCI and NVMe paths check local retirement. Generic
//! `external` has no checked completion record. All these cases therefore
//! remain not established.

/// One occupied port is required to attempt retirement. An ordinary
/// selected disk still goes through the generic IDENTIFY and GPT checks.
pub fn attempt_reset(local: bool, occupied: impl FnOnce() -> u32) -> bool {
    local && occupied() == 1
}

/// A failed retirement is a missing recovery capability. It does not
/// change the result of any ordinary I/O, link or identity check.
pub fn installed_fence(reset: bool, confirm: impl FnOnce() -> bool) -> Fence {
    if reset && confirm() {
        Fence::LocalAhci
    } else {
        classify(Backend::Ahci, true, Declaration::None, false)
    }
}

/// AHCI 10.4.2 orders error acknowledgement before waiting for the
/// signature FIS. At first takeover IDENTIFY is still unavailable.
pub fn reset_ready(
    link_up: impl FnOnce() -> bool,
    clear_errors: impl FnOnce() -> bool,
    ready: impl FnOnce(u64) -> bool,
    rotation: Option<u16>,
) -> bool {
    link_up() && clear_errors() && ready(if rotation == Some(1) { 10_000 } else { 32_000 })
}

/// AHCI 1.3.1 §10.4.2. Read back the control write before timing
/// the pulse. Link and task status are checked after release.
pub fn reset_asserted(sctl: u32) -> bool {
    sctl & 15 == 1
}

/// Post-COMRESET observation, before allowing command issue.
#[derive(Clone, Copy, Debug)]
pub struct ResetSample {
    pub sctl: u32,
    pub cmd: u32,
    pub ssts: u32,
    pub sig: u32,
    pub tfd: u32,
    pub ci: u32,
    pub sact: u32,
    pub fbs: u32,
}
impl ResetSample {
    // SATA Rev 3.4 DHR2, Figure 307 (ordinary ATA). The error byte
    // distinguishes successful diagnostics from DHR3 (Figure 310).
    // Status bits 6:4 are device specific here, never on I/O completion.
    pub fn retired(self) -> bool {
        self.port_idle() && self.tfd & !0x70 == 0x100
    }

    fn port_idle(self) -> bool {
        self.sctl & 15 == 0
            && self.cmd & 0xc011 == 0x4010
            && self.ssts & 0xf0f == 0x103
            && self.sig == 0x101
            && self.ci == 0
            && self.sact == 0
            && self.fbs & 1 == 0
    }
}

/// The operator's `storage-fence=` value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Declaration {
    None,
    Controller,
    External,
    /// A value this kernel does not know: never a fence.
    Invalid,
}

impl Declaration {
    pub fn parse(value: Option<&[u8]>) -> Self {
        match value {
            None => Self::None,
            Some(b"controller") => Self::Controller,
            Some(b"external") => Self::External,
            Some(_) => Self::Invalid,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    Ata,
    Nvme,
    /// Generic AHCI outside the checked local transition.
    Ahci,
    /// A boot module in RAM (`block-module`, src/ram_block.rs): fresh from
    /// the boot medium every boot, so no earlier generation's command can
    /// land in it. Nothing is retired, so nothing is claimed: the file
    /// server sees `fence=none` and its first-boot path, which is what a
    /// fresh image is.
    Ram,
    /// virtio-blk (#232): the probe resets the device (status 0 read back)
    /// before building its queue, which says nothing about a command the
    /// host's backing service may still hold, like NVMe's disable.
    Virtio,
}

/// The classification, with the word the console line and the file server
/// print.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fence {
    LocalAhci,
    LocalNvme,
    /// No fence: a successor of an unclean end must not write.
    NotEstablished(Reason),
}

/// Why no fence is established.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    /// No `storage-fence=` option.
    NotDeclared,
    /// `storage-fence=` named a value this kernel does not know.
    InvalidDeclaration,
    /// `controller` on a backend whose driver performs no reset.
    NoControllerReset,
    /// Controller state says nothing about a retained backing-service command.
    BackendUnverified,
    /// No checked external retirement mechanism was supplied.
    ExternalUnverified,
    /// The device is read-only this boot: there is nothing to fence.
    ReadOnly,
}

impl Reason {
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotDeclared => "not_declared",
            Self::InvalidDeclaration => "invalid_declaration",
            Self::NoControllerReset => "no_controller_reset",
            Self::BackendUnverified => "backend_unverified",
            Self::ExternalUnverified => "external_unverified",
            Self::ReadOnly => "read_only",
        }
    }
}

impl Fence {
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalAhci => "local-ahci",
            Self::LocalNvme => "local-nvme",
            Self::NotEstablished(_) => "none",
        }
    }

    /// The two-bit word init receives (`program::init_with_fence`).
    pub const fn word(self) -> u64 {
        match self {
            Self::LocalAhci | Self::LocalNvme => crate::program::INIT_FENCE_LOCAL,
            Self::NotEstablished(_) => crate::program::INIT_FENCE_NONE,
        }
    }
}

/// `controller_disabled`: the NVMe probe observed CSTS.RDY=0 with CC.EN=0
/// before rebuilding its queues (always true of a probe that succeeded;
/// carried so the rule does not depend on that).
pub fn classify(
    backend: Backend,
    writable: bool,
    declaration: Declaration,
    controller_disabled: bool,
) -> Fence {
    if !writable {
        return Fence::NotEstablished(Reason::ReadOnly);
    }
    match declaration {
        Declaration::None => Fence::NotEstablished(Reason::NotDeclared),
        Declaration::Invalid => Fence::NotEstablished(Reason::InvalidDeclaration),
        Declaration::External => Fence::NotEstablished(Reason::ExternalUnverified),
        Declaration::Controller => match backend {
            Backend::Nvme | Backend::Virtio if controller_disabled => {
                Fence::NotEstablished(Reason::BackendUnverified)
            }
            Backend::Nvme | Backend::Ata | Backend::Ahci | Backend::Ram | Backend::Virtio => {
                Fence::NotEstablished(Reason::NoControllerReset)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarations_parse_exactly() {
        assert_eq!(Declaration::parse(None), Declaration::None);
        assert_eq!(
            Declaration::parse(Some(b"controller")),
            Declaration::Controller
        );
        assert_eq!(Declaration::parse(Some(b"external")), Declaration::External);
        for other in [&b""[..], b"Controller", b"controller ", b"reset", b"none"] {
            assert_eq!(
                Declaration::parse(Some(other)),
                Declaration::Invalid,
                "{other:?}"
            );
        }
    }

    #[test]
    fn declarations_never_establish_an_external_fence() {
        for backend in [
            Backend::Ata,
            Backend::Nvme,
            Backend::Ahci,
            Backend::Ram,
            Backend::Virtio,
        ] {
            assert_eq!(
                classify(backend, true, Declaration::None, true),
                Fence::NotEstablished(Reason::NotDeclared)
            );
            assert_eq!(
                classify(backend, true, Declaration::Invalid, true),
                Fence::NotEstablished(Reason::InvalidDeclaration)
            );
            assert_eq!(
                classify(backend, true, Declaration::External, false),
                Fence::NotEstablished(Reason::ExternalUnverified)
            );
        }
    }

    #[test]
    fn nvme_disable_does_not_establish_backing_command_retirement() {
        assert_eq!(
            classify(Backend::Nvme, true, Declaration::Controller, true),
            Fence::NotEstablished(Reason::BackendUnverified)
        );
        assert_eq!(
            classify(Backend::Nvme, true, Declaration::Controller, false),
            Fence::NotEstablished(Reason::NoControllerReset)
        );
        assert_eq!(
            classify(Backend::Ata, true, Declaration::Controller, true),
            Fence::NotEstablished(Reason::NoControllerReset)
        );
        assert_eq!(
            classify(Backend::Ahci, true, Declaration::Controller, false),
            Fence::NotEstablished(Reason::NoControllerReset)
        );
    }

    /// A RAM module has no controller and no predecessor; it claims nothing.
    #[test]
    fn a_ram_module_claims_no_fence() {
        assert_eq!(
            classify(Backend::Ram, true, Declaration::None, false),
            Fence::NotEstablished(Reason::NotDeclared)
        );
        assert_eq!(
            classify(Backend::Ram, true, Declaration::Controller, false),
            Fence::NotEstablished(Reason::NoControllerReset)
        );
        assert_eq!(
            classify(Backend::Ram, false, Declaration::Controller, false),
            Fence::NotEstablished(Reason::ReadOnly)
        );
    }

    #[test]
    fn a_read_only_device_has_nothing_to_fence() {
        for declaration in [
            Declaration::None,
            Declaration::Controller,
            Declaration::External,
        ] {
            assert_eq!(
                classify(Backend::Nvme, false, declaration, true),
                Fence::NotEstablished(Reason::ReadOnly)
            );
        }
    }

    #[test]
    fn every_current_backend_and_declaration_forwards_no_fence() {
        for backend in [
            Backend::Ata,
            Backend::Nvme,
            Backend::Ahci,
            Backend::Ram,
            Backend::Virtio,
        ] {
            for declaration in [
                Declaration::None,
                Declaration::Controller,
                Declaration::External,
                Declaration::Invalid,
            ] {
                for writable in [false, true] {
                    for disabled in [false, true] {
                        let fence = classify(backend, writable, declaration, disabled);
                        assert_eq!(fence.name(), "none");
                        assert_eq!(fence.word(), crate::program::INIT_FENCE_NONE);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod local_tests {
    use super::*;
    #[test]
    fn only_a_confirmed_single_port_grants_local_recovery() {
        for occupied in 0..=2 {
            for reset in [false, true] {
                for confirm in [false, true] {
                    let checked = attempt_reset(true, || occupied) && reset;
                    let fence = installed_fence(checked, || confirm);
                    if occupied == 1 && reset && confirm {
                        assert_eq!(fence, Fence::LocalAhci);
                    } else {
                        assert_eq!(fence.word(), crate::program::INIT_FENCE_NONE);
                    }
                }
            }
        }
        assert!(!attempt_reset(false, || panic!("ordinary selection")));
    }

    #[test]
    fn clear_link_errors_before_waiting_for_spin_up() {
        let phase = core::cell::Cell::new(0);
        for rotation in [None, Some(0), Some(7200), Some(65535), Some(1)] {
            phase.set(0);
            assert!(reset_ready(
                || {
                    phase.set(1);
                    true
                },
                || {
                    assert_eq!(phase.replace(2), 1);
                    true
                },
                |ticks| {
                    assert_eq!(phase.get(), 2);
                    if rotation == Some(1) {
                        ticks == 10_000
                    } else {
                        ticks >= 31_000
                    }
                },
                rotation
            ));
        }
        assert!(!reset_ready(|| false, || panic!(), |_| panic!(), None));
        assert!(!reset_ready(|| true, || false, |_| panic!(), None));
    }

    #[test]
    fn recovery_across_comreset_without_visible_link_loss() {
        // QEMU-like trace. SControl accepts the pulse while SStatus stays
        // online and TFD only supplies the reset signature on release.
        let released = ResetSample {
            sctl: 0x300,
            cmd: 0x4010,
            ssts: 0x123,
            sig: 0x101,
            tfd: 0x130,
            ci: 0,
            sact: 0,
            fbs: 0,
        };
        let asserted = ResetSample {
            sctl: 0x301,
            tfd: 0x50,
            ..released
        };
        // The former joint observation would reject every assertion sample.
        assert!(!(asserted.ssts & 15 == 0 && asserted.tfd & 255 == 0x7f));
        let first = (&b"serial"[..], &b"disk"[..], 4096);
        let recover = |sample: ResetSample, second| {
            let pulse = reset_asserted(asserted.sctl);
            let ready = reset_ready(
                || sample.ssts & 15 == 3,
                || true,
                |_| sample.retired(),
                None,
            );
            installed_fence(pulse && ready, || {
                crate::ahci_command::same_disk(first, second)
            })
        };
        assert_eq!(recover(released, first), Fence::LocalAhci);
        for stuck in [
            ResetSample {
                ssts: 0x121,
                ..released
            },
            ResetSample {
                tfd: 0x1b0,
                ..released
            },
            ResetSample {
                tfd: 0x138,
                ..released
            },
            ResetSample {
                sig: 0xeb140101,
                ..released
            },
            ResetSample { ci: 1, ..released },
            ResetSample {
                sact: 1,
                ..released
            },
        ] {
            assert_eq!(
                recover(stuck, first).word(),
                crate::program::INIT_FENCE_NONE
            );
        }
        for changed in [
            (&b"swap"[..], first.1, first.2),
            (first.0, &b"other"[..], first.2),
            (first.0, first.1, first.2 + 1),
        ] {
            assert_eq!(
                recover(released, changed).word(),
                crate::program::INIT_FENCE_NONE
            );
        }
    }

    #[test]
    fn retirement_requires_the_whole_port_transition() {
        assert!(reset_asserted(1));
        assert!(!reset_asserted(0));
        assert!(!reset_asserted(3));
        let ok = ResetSample {
            sctl: 0,
            cmd: 0x4010,
            ssts: 0x123,
            sig: 0x101,
            tfd: 0x150,
            ci: 0,
            sact: 0,
            fbs: 0,
        };
        assert!(ok.retired());
        for status in 0..=255 {
            for error in [0, 1, 2, 0x7f, 0x80, 0xff] {
                let tfd = error << 8 | status;
                assert_eq!(
                    ResetSample { tfd, ..ok }.retired(),
                    error == 1 && status & !0x70 == 0,
                    "reset {tfd:#x}"
                );
            }
        }
        for failed in [
            ResetSample { ci: 2, ..ok },
            ResetSample {
                sact: 1 << 31,
                ..ok
            },
            ResetSample { cmd: 0x4011, ..ok },
            ResetSample { cmd: 0, ..ok },
            ResetSample { cmd: 0xc010, ..ok },
            ResetSample { tfd: 0, ..ok },
            ResetSample { tfd: 0x80, ..ok },
            ResetSample { tfd: 8, ..ok },
            ResetSample { sig: 0, ..ok },
            ResetSample { ssts: 0x121, ..ok },
            ResetSample { sctl: 1, ..ok },
            ResetSample { fbs: 1, ..ok },
        ] {
            assert!(!failed.retired());
        }
    }
}
