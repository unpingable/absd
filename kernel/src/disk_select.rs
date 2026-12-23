//! Which device is the boot's disk, resolved once from the boot line (lane
//! nvme-contain-20261203 revision 2; owner guidance 2026-12-04: one value,
//! consumed by every path, re-derived by none).
//!
//! `bind_admit::parse` reads the line's words once and stores the result
//! in `Words::disk`; the plan (`bind_plan::Request::disk`), the explicit
//! `dma-contain=` check (`dma_contain::check_options`), automatic
//! containment (`bind_admit::started_drivers`), block initialisation
//! (`block::probe`) and the plan's report (`today=unbound(other-disk)`)
//! all take that value.
//!
//! The order is `block::probe`'s: a RAM module, then a named virtio disk,
//! then a named AHCI disk; otherwise the default storage path (the NVMe the
//! planner binds, or the legacy ATA path).

/// The boot's disk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disk {
    /// No other disk is named: the NVMe the planner binds is the disk.
    Default,
    /// `block-module`: the RAM module.
    Module,
    /// `virtio-blk=` or `virtio-blk-write=`.
    Virtio,
    /// `ahci-disk=` or `ahci-write=`.
    Ahci,
}

impl Disk {
    /// Whether the NVMe is the disk: only when nothing else is named.
    pub const fn nvme(self) -> bool {
        matches!(self, Disk::Default)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Disk::Default => "default",
            Disk::Module => "module",
            Disk::Virtio => "virtio",
            Disk::Ahci => "ahci",
        }
    }
}

/// The words that name a disk, with what each names. A word ending in `=`
/// matches by prefix (with or without a value), any other exactly.
pub const WORDS: [(&[u8], Disk); 5] = [
    (b"block-module", Disk::Module),
    (b"virtio-blk=", Disk::Virtio),
    (b"virtio-blk-write=", Disk::Virtio),
    (b"ahci-disk=", Disk::Ahci),
    (b"ahci-write=", Disk::Ahci),
];

/// What the words seen so far name.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Seen {
    module: bool,
    virtio: bool,
    ahci: bool,
}

impl Seen {
    pub const NONE: Seen = Seen {
        module: false,
        virtio: false,
        ahci: false,
    };

    /// Notes one boot word.
    pub fn note(&mut self, word: &[u8]) {
        for (name, disk) in WORDS {
            let matched = if name.ends_with(b"=") {
                word.starts_with(name)
            } else {
                word == name
            };
            if matched {
                match disk {
                    Disk::Module => self.module = true,
                    Disk::Virtio => self.virtio = true,
                    Disk::Ahci => self.ahci = true,
                    Disk::Default => {}
                }
            }
        }
    }

    /// The disk, in `block::probe`'s order.
    pub fn disk(self) -> Disk {
        if self.module {
            Disk::Module
        } else if self.virtio && !cfg!(absd_mutant_disk_select_ignores_virtio) {
            // Mutant: a named virtio disk is not a selection (the explicit
            // NVMe check before revision 2).
            Disk::Virtio
        } else if self.ahci {
            Disk::Ahci
        } else {
            Disk::Default
        }
    }
}

/// The words that give an `ahci@` target a selected identity: a disk
/// (`ahci-disk=`, `ahci-write=`) or the read-only maintenance target, which
/// is an identity beside the module, not a disk. One list for the contain
/// check (`dma_contain::check_options`, `needs-ahci-disk`) and the plan's
/// started drivers (`bind_admit::started_drivers`), which each restated it.
pub const AHCI_IDENTITY_WORDS: [&[u8]; 3] = [b"ahci-disk=", b"ahci-write=", b"maintenance-target="];

/// Whether the line gives the AHCI target an identity ([`AHCI_IDENTITY_WORDS`]).
pub fn ahci_identity(selected: impl Fn(&[u8]) -> bool) -> bool {
    // Mutant: the maintenance target is not an identity (one copy's rule).
    let words = if cfg!(absd_mutant_disk_select_ahci_identity_split) {
        &AHCI_IDENTITY_WORDS[..2]
    } else {
        &AHCI_IDENTITY_WORDS[..]
    };
    words.iter().any(|word| selected(word))
}

/// The disk a line names, from its words.
pub fn select<'a>(words: impl IntoIterator<Item = &'a [u8]>) -> Disk {
    let mut seen = Seen::NONE;
    for word in words {
        seen.note(word);
    }
    seen.disk()
}

#[cfg(test)]
mod tests;
