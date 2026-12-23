//! The `dma-contain=` boot word (#111, #123 step 2; design:
//! docs/superpowers/specs/2026-11-04-amdvi-operator-design.md section 4).
//! Pure: what the word names and which other boot words it cannot run with.

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Bdf {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Word {
    pub ahci: Option<Bdf>,
    pub rtl8125: Option<Bdf>,
    /// `xhci@BB:DD.F` (lane xhci-contain-20261203): the USB keyboard's
    /// controller, contained by the AMD-Vi operator.
    pub xhci: Option<Bdf>,
    /// `nvme@BB:DD.F` (lane nvme-contain-20261203): the NVMe controller a
    /// boot with no other storage selection reads.
    pub nvme: Option<Bdf>,
    pub hda: Option<Bdf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WordRefusal {
    Empty,
    UnknownDriver,
    Address,
    DuplicateDriver,
    SameFunction,
    Conflict,
    NeedsDisk,
    NeedsNetBackend,
    NeedsNetProbe,
    CheckNeedsDisk,
    /// `block-module` beside an AHCI target or disk option: the RAM image
    /// and a SATA disk cannot both be the one block device.
    ModuleWithDisk,
    /// `i219@` without `net-i219` where its consumer reads it.
    NeedsIntelNet,
    /// `xhci@` without `usb-keyboard`, the one word that starts the driver.
    NeedsUsbKeyboard,
    /// `nvme@` beside a selection that makes another device the disk
    /// (`ahci-disk=`, `ahci-write=`, `block-module`): the NVMe target would
    /// never be probed.
    NvmeNotTheDisk,
    /// A name this machine's remapping backend has no operator path for
    /// (`i219` on AMD-Vi, `xhci` on VT-d): the same syntax on every backend,
    /// refused by name where it is not supported (owner ruling 2026-12-04).
    NotOnBackend,
    /// A legacy install word missing its AHCI target or mixing transports.
    InstallTarget,
    /// An install boot without exactly one selected `ahci-write=` disk.
    InstallDisk,
    /// An install boot carrying a word outside [`INSTALL_COMPANIONS`], or
    /// `native-install` not as the boot mode.
    InstallWord,
}

impl Word {
    /// No target named.
    pub const NONE: Word = Word {
        ahci: None,
        rtl8125: None,
        xhci: None,
        nvme: None,
        hda: None,
    };

    /// `dma-contain=none`: the unit comes up with nothing armed.
    pub fn is_census(&self) -> bool {
        self.ahci.is_none()
            && self.rtl8125.is_none()
            && self.xhci.is_none()
            && self.nvme.is_none()
            && self.hda.is_none()
    }
}

impl WordRefusal {
    pub fn word(self) -> &'static str {
        match self {
            WordRefusal::Empty => "empty",
            WordRefusal::UnknownDriver => "unknown-driver",
            WordRefusal::Address => "address",
            WordRefusal::DuplicateDriver => "duplicate-driver",
            WordRefusal::SameFunction => "same-function",
            WordRefusal::Conflict => "conflict",
            WordRefusal::NeedsDisk => "needs-ahci-disk",
            WordRefusal::NeedsNetBackend => "needs-net-rtl8125",
            WordRefusal::NeedsNetProbe => "needs-net",
            WordRefusal::CheckNeedsDisk => "check-needs-ahci",
            WordRefusal::ModuleWithDisk => "block-module-with-ahci",
            WordRefusal::NeedsIntelNet => "needs-net-i219",
            WordRefusal::NeedsUsbKeyboard => "needs-usb-keyboard",
            WordRefusal::NvmeNotTheDisk => "nvme-not-the-disk",
            WordRefusal::NotOnBackend => "driver-not-on-backend",
            WordRefusal::InstallTarget => "install-target",
            WordRefusal::InstallDisk => "install-disk",
            WordRefusal::InstallWord => "install-word",
        }
    }
}

/// Boot words that run with `dma-contain`. Everything else in src/main.rs is
/// in [`REFUSED_WORDS`] or [`INSTALL_WORDS`]; a host test fails on a word in
/// none of them.
pub const COMPATIBLE_WORDS: &[&[u8]] = &[
    b"acpi",
    b"acpi-poweroff",
    b"acpi-reset-qemu",
    b"ahci-disk=",
    b"ahci-write=",
    // Experimental served-from-RAM profile (src/ram_block.rs): the device
    // is a boot module, CPU-written RAM; no controller, no DMA domain.
    b"block-module",
    b"block-partition=",
    b"block-probe",
    b"dma-contain-census-seconds=",
    b"dma-contain-check",
    b"dma-contain-inject=",
    b"dma-contain=",
    b"dma-report",
    b"durable=",
    b"external",
    b"external-live",
    b"fsd",
    b"hda-enable",
    b"halt-on-exit",
    b"local-input",
    b"strict-isolation",
    b"maintenance-target=",
    b"maintenance-partition=",
    b"mouse", // Value of usb-pointer=, consumed by xHCI.
    b"net",
    b"net-probe",
    // Like plain net, subject to the binding gate. No 82540 install target.
    b"net-82540",
    b"net-rtl8125",
    b"rtl8125-no-phy-tuning",
    b"served",
    b"shell",
    b"storage-fence=",
];

/// Boot words that reach a device outside the named targets, or are
/// qualification modes this path does not support. Some are values of other
/// options rather than words of their own; refusing those is harmless.
pub const REFUSED_WORDS: &[&[u8]] = &[
    b"acpi-test",
    // #218 user-space device owner: arms bus mastering outside any ABSD
    // domain (VM envelope only), so never in contain mode.
    b"udev=",
    b"ahci-census",
    b"ahci-census-pretend-raid",
    b"ahci-census-pretend-stuck-stop",
    b"ahci-pretend-decode-off",
    b"ahci-pretend-pending=",
    b"amdvi-enforce-test",
    b"amdvi-oracle=1",
    // The legacy ATA ports are a controller the contain boot did not name.
    b"ata-legacy",
    b"batch-import",
    // The read-only binding plan is an option of the `survey` mode, which a
    // contain boot never reaches.
    b"bind-plan",
    b"vtd-enforce-test",
    b"block-partition-qualify",
    b"bsp-refusal-test",
    b"cpu-identity-alias",
    b"cpu-identity-uninitialized",
    b"cpu-identity-wrong-id",
    // The virtual development profile binds devices on an assumption about
    // the host; a contain boot arms only inside its own domains.
    b"dev-vm",
    // The experimental profile binds devices outside every domain.
    b"dma-experimental",
    // Firmware-left bus mastering is quiesced in ordinary boots only
    // (src/bind.rs); a contain boot does not run it and does not ignore
    // the word.
    b"dma-quiesce=",
    b"dma-uncontained=",
    b"enumeration-hold",
    b"fault-test",
    b"fpu-test",
    b"fuzz",
    b"handoff-negative-test",
    b"hostile",
    b"i219-init",
    b"install-consent=",
    b"install-source=",
    b"loader-source=",
    b"kernel-fault-test",
    b"kernel-stack-overflow-test",
    b"late-entry",
    b"machine-recover-test",
    b"masked-vector",
    b"mwm-demo",
    b"mwm-fault",
    b"net-i219",
    b"nic-ring-fault",
    b"nic-tx-hold",
    b"nic-tx-hold-stuck",
    b"nvme-qualify-verify",
    b"nvme-qualify-write",
    b"nvme-write=",
    // Only the closed dma-contain=storage profile accepts these. Its
    // installed root must be bound for safe mode, which rescue also needs.
    // Legacy explicit targets must grant neither recovery mode.
    b"root-bind=",
    b"safe-mode",
    b"rescue-media",
    b"pci-unassign-test",
    b"pcm-death",
    b"pcm-enable",
    b"pcm-probe",
    b"pcm-stop",
    b"pcm-tone",
    b"pcm-underrun",
    // The i8042 keyboard does no DMA. Refused only because IRQ1 and the
    // keyboard pump have not been run beside a contained unit.
    b"ps2-keyboard",
    b"ps2-pointer",
    b"reset-timeout",
    b"rt-class",
    b"rt-test",
    b"rtl8125-hold=",
    b"rtl8125-hole",
    b"rtl8125-linkdiag",
    b"rtl8125-loopback",
    b"rtl8125-no-loopback",
    b"rtl8125-phy",
    b"rtl8125-probe",
    b"rtl8125-short-rx",
    b"rtl8125-wire",
    b"rtl8125-wire-passes=",
    b"served-fsd-exit-test",
    b"served-fsd-hang-test",
    b"smp-ap-app",
    b"smp-ap-rt-refuse",
    b"smp-ap-user-refuse",
    b"smp-app-cpu=",
    b"smp-app-leaf-meter",
    b"smp-app-scale-bad-output",
    b"smp-app-scale-no-timer",
    b"smp-app-skip-timer",
    b"smp-bench-up",
    b"smp-bsp-app",
    b"smp-bsp-frame-budget-mutant",
    b"smp-bsp-refusal-mutant",
    b"smp-capacity-ignore-reservation",
    b"smp-cpus=",
    b"smp-cpus=2",
    b"smp-cpus=4",
    b"smp-cpus=6",
    b"smp-created-stop",
    b"smp-device-first-poll",
    b"smp-fpu-crosswire",
    b"smp-fpu-migration-test",
    b"smp-fpu-skip-restore",
    b"smp-kernel-only",
    b"smp-lifecycle",
    b"smp-migrate-early",
    b"smp-multicore-pressure",
    b"smp-nvme-skip-first-poll",
    b"smp-nway-restore-sentinel",
    b"smp-nway-retained-cancel",
    b"smp-nway-terminal-cpu",
    b"smp-nway-test",
    b"smp-queue-duplicate",
    b"smp-queue-lost",
    b"smp-real-app-scale",
    b"smp-rt-core-policy",
    b"smp-scale-meter-off",
    b"smp-scale-omit-path",
    b"smp-scale-short-work",
    b"smp-scale-test",
    b"smp-scale-wrong-path",
    b"smp-scheduler-test",
    b"smp-startup-fail-actor",
    b"smp-startup-last-window-omit",
    b"smp-startup-nway-test",
    b"smp-startup-skip-map",
    b"smp-timer-disabled",
    b"smp-timer-fpu-restore",
    b"smp-timer-no-eoi",
    b"smp-timer-no-schedule",
    b"smp-timer-return-reset",
    b"smp-timer-rt-owner",
    b"smp-user-bench",
    b"smp-user-double-claim",
    b"smp-user-early-ack",
    b"smp-user-early-finish",
    b"smp-user-lost-wake",
    b"smp-user-preempt",
    b"smp-user-pressure",
    b"smp-user-serialized",
    b"smp-user-startup",
    b"smp-user-test",
    b"survey",
    b"tsc-calibration-stall",
    b"usb-audio",
    b"usb-keyboard",
    b"usb-keyboard-fault=",
    b"usb-keyboard-observe",
    b"usb-keyboard-recover",
    b"usb-keyboard-recovery-test=",
    b"usb-keyboard-test",
    b"usb-pointer=",
    // #232: a virtio-blk device is never a contained target.
    b"virtio-blk-write=",
    b"virtio-blk=",
    b"whole-ram-test",
    b"xhci-controller",
    b"xhci-fault=",
    b"xhci-firmware=",
    b"xhci-hotplug",
    b"xhci-observe",
    b"xhci-pagesize=",
    b"xhci-probe",
    b"xhci-quiesce",
    b"xhci-rounds=",
    b"xhci-scratchpads=",
];

/// Classification for the main.rs boot-word tripwire. Only the named test
/// feature turns this word into an active containment refusal.
#[cfg(any(test, feature = "runtime-memory-smp-test"))]
const RUNTIME_MEMORY_TEST_WORDS: &[&[u8]] = &[b"runtime-memory-missing-ack"];

/// absd-coord #123/#143: the native installer's
/// physical binding. These words are refused by [`check_options`] like
/// [`REFUSED_WORDS`]; only [`check_boot`] admits them, and only on a line
/// that selects an admitted protected storage profile. USB controllers
/// are discovered when the protected installer starts.
/// `install-consent=` (the blank-disk QEMU pilot) stays in [`REFUSED_WORDS`]:
/// a contained install is always the consent-bound overwrite.
pub const INSTALL_WORDS: &[&[u8]] = &[
    b"native-install",
    b"install-overwrite=",
    b"install-payload=",
];

/// The only [`COMPATIBLE_WORDS`] an install boot may carry. Everything that
/// mounts, serves or selects another device (`fsd`, `served`, `durable=`,
/// `block-partition=`, `block-module`, `ahci-disk=`, `maintenance-target=`,
/// `shell`, `external`, ...) is refused beside an install word.
pub fn discover_ahci(candidates: impl IntoIterator<Item = Bdf>) -> Result<Bdf, WordRefusal> {
    let mut candidates = candidates.into_iter();
    let first = candidates.next().ok_or(WordRefusal::InstallTarget)?;
    if candidates.next().is_some() {
        return Err(WordRefusal::InstallTarget);
    }
    Ok(first)
}

/// The optional explicit network selection on an otherwise portable line.
pub fn automatic_ahci(value: &[u8]) -> Result<Option<Bdf>, WordRefusal> {
    if value == b"ahci@auto" {
        return Ok(None);
    }
    let nic = value
        .strip_prefix(b"ahci@auto,rtl8125@")
        .ok_or(WordRefusal::UnknownDriver)?;
    Ok(Some(address(nic).ok_or(WordRefusal::Address)?))
}

pub const INSTALL_COMPANIONS: &[&[u8]] = &[
    b"dma-contain=",
    b"ahci-write=",
    b"halt-on-exit",
    b"strict-isolation",
    b"dma-report",
    b"net",
    b"net-rtl8125",
];

/// Words that start a named driver, so a census cannot carry them.
/// The first word on the line that a contain boot refuses as a conflict
/// (`REFUSED_WORDS`), for the line that says why containment was not
/// entered.
pub fn conflicting_word(has: impl Fn(&[u8]) -> bool) -> Option<&'static [u8]> {
    REFUSED_WORDS.iter().copied().find(|word| has(word))
}

const DRIVER_WORDS: &[&[u8]] = &[
    b"ahci-disk=",
    b"ahci-write=",
    b"maintenance-target=",
    b"net-rtl8125",
];

fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// `BB:DD.F`, lower-case hexadecimal, exactly that long.
pub(crate) fn address(text: &[u8]) -> Option<Bdf> {
    let &[b1, b0, b':', d1, d0, b'.', f] = text else {
        return None;
    };
    let device = hex(d1)? << 4 | hex(d0)?;
    let function = hex(f)?;
    if device > 0x1f || function > 7 {
        return None;
    }
    Some(Bdf {
        bus: hex(b1)? << 4 | hex(b0)?,
        device,
        function,
    })
}

/// The value of `dma-contain=`: `none`, or comma-separated `driver@BB:DD.F`
/// with at most one entry per driver.
pub fn parse(word: &[u8]) -> Result<Word, WordRefusal> {
    if word.is_empty() {
        return Err(WordRefusal::Empty);
    }
    let mut found = Word::NONE;
    if word == b"none" {
        return Ok(found);
    }
    for entry in word.split(|&byte| byte == b',') {
        let at = entry
            .iter()
            .position(|&byte| byte == b'@')
            .ok_or(WordRefusal::UnknownDriver)?;
        let slot = match &entry[..at] {
            b"ahci" => &mut found.ahci,
            b"rtl8125" => &mut found.rtl8125,
            b"xhci" => &mut found.xhci,
            b"nvme" => &mut found.nvme,
            b"hda" => &mut found.hda,
            _ => return Err(WordRefusal::UnknownDriver),
        };
        if slot.is_some() {
            return Err(WordRefusal::DuplicateDriver);
        }
        *slot = Some(address(&entry[at + 1..]).ok_or(WordRefusal::Address)?);
    }
    let named = [found.ahci, found.rtl8125, found.xhci, found.nvme, found.hda];
    for (at, first) in named.iter().enumerate() {
        if first.is_some() && named[at + 1..].contains(first) {
            return Err(WordRefusal::SameFunction);
        }
    }
    Ok(found)
}

/// The boot words a named driver needs although [`REFUSED_WORDS`] lists
/// them: each starts or concerns only the one driver that name contains,
/// and nothing else. (The same rule as lane vtd-contain-20261203's
/// `started_by`.) `usb-keyboard` starts the named xHCI's driver and
/// `usb-keyboard-recover`, `usb-pointer=mouse` and `usb-audio` use that requester;
/// `nvme-write=` makes the contained NVMe's namespace writable when its
/// serial matches (and the build has writes); with no `nvme@` it stays a
/// conflict.
fn started_by(word: &Word, refused: &[u8]) -> bool {
    (word.xhci.is_some()
        && matches!(
            refused,
            b"usb-keyboard" | b"usb-keyboard-recover" | b"usb-pointer=" | b"usb-audio"
        ))
        || (word.nvme.is_some() && refused == b"nvme-write=")
        || (cfg!(feature = "contain-qemu-fixture")
            && word.hda.is_some()
            && refused == b"ps2-keyboard")
}

/// Whether the rest of the boot line can run with `word`. `has(w)` answers
/// whether the line holds boot word `w` in any position; for a word ending in
/// `=`, one with that prefix. A conflict counts wherever it appears.
/// `selected(w)` answers whether `w` is where its consumer reads it: a word in
/// a position its consumer ignores has selected nothing.
/// Install words count as conflicts here; [`check_boot`] is the only way in.
pub fn check_options(
    word: &Word,
    has: impl Fn(&[u8]) -> bool,
    selected: impl Fn(&[u8]) -> bool,
    disk: crate::disk_select::Disk,
) -> Result<(), WordRefusal> {
    if INSTALL_WORDS.iter().any(|w| has(w)) {
        return Err(WordRefusal::Conflict);
    }
    check_common(word, &has, &selected, disk)
}

/// Check the legacy explicit ABSDINS1 grammar. Addresses are requests:
/// the planner and backend must still admit the named hardware, and the
/// disk must match the payload and be re-identified before writing.
/// ABSDINS2 uses storage_profile and discovers candidates after PCI census.
pub fn check_boot(
    named: &Named,
    has: impl Fn(&[u8]) -> bool,
    selected: impl Fn(&[u8]) -> bool,
    disk: crate::disk_select::Disk,
    write_words: usize,
) -> Result<(), WordRefusal> {
    if !INSTALL_WORDS.iter().any(|w| has(w)) {
        return check_named_options(named, has, selected, disk);
    }
    if !selected(b"native-install") {
        return Err(WordRefusal::InstallWord);
    }
    let word = &named.word;
    if word.ahci.is_none() || word.nvme.is_some() || word.hda.is_some() || named.intel_eth.is_some()
    {
        return Err(WordRefusal::InstallTarget);
    }
    if word.xhci.is_some() {
        return Err(WordRefusal::InstallWord);
    }
    // Mutant: the installer's disk is read from its own word alone, not
    // from the line's one resolved selection.
    let resolved =
        cfg!(absd_mutant_install_disk_unresolved) || disk == crate::disk_select::Disk::Ahci;
    if !resolved || write_words != 1 || !selected(b"ahci-write=") {
        return Err(WordRefusal::InstallDisk);
    }
    if COMPATIBLE_WORDS
        .iter()
        .any(|w| !INSTALL_COMPANIONS.contains(w) && has(w))
    {
        return Err(WordRefusal::InstallWord);
    }
    check_common(word, &has, &selected, disk)
}

fn check_common(
    word: &Word,
    has: &impl Fn(&[u8]) -> bool,
    selected: &impl Fn(&[u8]) -> bool,
    disk: crate::disk_select::Disk,
) -> Result<(), WordRefusal> {
    if !cfg!(absd_mutant_contain_conflict_ignored)
        && REFUSED_WORDS.iter().any(|w| !started_by(word, w) && has(w))
    {
        return Err(WordRefusal::Conflict);
    }
    #[cfg(feature = "runtime-memory-smp-test")]
    if RUNTIME_MEMORY_TEST_WORDS.iter().any(|w| has(w)) {
        return Err(WordRefusal::Conflict);
    }
    if word.is_census() && DRIVER_WORDS.iter().any(|w| has(w)) {
        return Err(WordRefusal::Conflict);
    }
    if word.ahci.is_none() && has(b"dma-contain-check") {
        return Err(WordRefusal::CheckNeedsDisk);
    }
    // The RAM profile selects no disk: `ahci-disk=` or `ahci-write=` beside
    // `block-module` would make a controller's disk a second device. A
    // read-only maintenance target is not a disk selection: it is an
    // additional identity beside the module, so `ahci@` is admitted for it.
    if has(b"block-module") && (has(b"ahci-disk=") || has(b"ahci-write=")) {
        return Err(WordRefusal::ModuleWithDisk);
    }
    if word.ahci.is_some() && !crate::disk_select::ahci_identity(selected) {
        return Err(WordRefusal::NeedsDisk);
    }
    if word.xhci.is_some() && !has(b"usb-keyboard") {
        return Err(WordRefusal::NeedsUsbKeyboard);
    }
    // The NVMe is the disk only when nothing else is: block::probe takes a
    // RAM module, a named AHCI disk or a named virtio disk first. `disk` is
    // the line's one resolved selection (`disk_select`).
    if word.nvme.is_some() && !disk.nvme() {
        return Err(WordRefusal::NvmeNotTheDisk);
    }
    if word.rtl8125.is_some() {
        if !selected(b"net-rtl8125") {
            return Err(WordRefusal::NeedsNetBackend);
        }
        if !selected(b"net") && !selected(b"net-probe") {
            return Err(WordRefusal::NeedsNetProbe);
        }
    }
    Ok(())
}

/// Every driver a `dma-contain=` word can name, on every backend (owner
/// ruling 2026-12-04, closing OQ-3); [`admit_names`] refuses by name a
/// driver the routed backend has no path for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Name {
    Ahci,
    Rtl8125,
    Nvme,
    Xhci,
    IntelEth,
    Hda,
}

impl Name {
    pub const ALL: [Name; 6] = [
        Name::Ahci,
        Name::Rtl8125,
        Name::Nvme,
        Name::Xhci,
        Name::IntelEth,
        Name::Hda,
    ];

    /// The name as written in the boot word.
    pub fn word(self) -> &'static str {
        match self {
            Name::Ahci => "ahci",
            Name::Rtl8125 => "rtl8125",
            Name::Nvme => "nvme",
            Name::Hda => "hda",
            Name::Xhci => "xhci",
            Name::IntelEth => "i219",
        }
    }

    /// The owner label of the driver's declaration in `dma_policy`, which
    /// is what a contain registration is bound to: `AHCI_BLOCK`,
    /// `RTL8125_CONTAINED`, `NVME`, `XHCI` and `I219`.
    pub fn owner(self) -> &'static str {
        match self {
            Name::Ahci => "ahci",
            Name::Rtl8125 => "rtl8125",
            Name::Nvme => "nvme",
            Name::Hda => "hda",
            Name::Xhci => "xhci",
            Name::IntelEth => "i219-spt",
        }
    }

    /// Not part of the AMD-Vi word (`xhci` and `nvme` are, since lanes
    /// xhci-contain-20261203 and nvme-contain-20261203).
    pub fn extended(self) -> bool {
        !matches!(
            self,
            Name::Ahci | Name::Rtl8125 | Name::Xhci | Name::Nvme | Name::Hda
        )
    }
}

/// A parsed word in the extended grammar: the AMD-Vi word plus `i219@`,
/// which only the VT-d operator has a path for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Named {
    /// The AMD-Vi word, its `xhci` and `nvme` included.
    pub word: Word,
    pub intel_eth: Option<Bdf>,
}

impl Named {
    pub fn get(&self, name: Name) -> Option<Bdf> {
        match name {
            Name::Ahci => self.word.ahci,
            Name::Rtl8125 => self.word.rtl8125,
            Name::Nvme => self.word.nvme,
            Name::Hda => self.word.hda,
            Name::Xhci => self.word.xhci,
            Name::IntelEth => self.intel_eth,
        }
    }

    fn slot(&mut self, name: Name) -> &mut Option<Bdf> {
        match name {
            Name::Ahci => &mut self.word.ahci,
            Name::Rtl8125 => &mut self.word.rtl8125,
            Name::Nvme => &mut self.word.nvme,
            Name::Hda => &mut self.word.hda,
            Name::Xhci => &mut self.word.xhci,
            Name::IntelEth => &mut self.intel_eth,
        }
    }

    /// Names a driver outside the AMD-Vi word.
    pub fn extended(&self) -> bool {
        Name::ALL
            .iter()
            .any(|name| name.extended() && self.get(*name).is_some())
    }

    pub fn is_census(&self) -> bool {
        Name::ALL.iter().all(|name| self.get(*name).is_none())
    }

    /// The named functions, in [`Name::ALL`] order.
    pub fn targets(&self) -> impl Iterator<Item = (Name, Bdf)> + '_ {
        Name::ALL
            .iter()
            .filter_map(|name| Some((*name, self.get(*name)?)))
    }
}

/// [`parse`] over the extended grammar. For a word naming only `ahci` and
/// `rtl8125` the result's `word` is exactly what [`parse`] returns, and the
/// refusals are the same; a word [`parse`] refuses as `UnknownDriver` only
/// because it names `nvme`, `xhci` or `i219` parses here.
pub fn parse_named(word: &[u8]) -> Result<Named, WordRefusal> {
    if word.is_empty() {
        return Err(WordRefusal::Empty);
    }
    let mut found = Named {
        word: Word::NONE,
        intel_eth: None,
    };
    if word == b"none" {
        return Ok(found);
    }
    for entry in word.split(|&byte| byte == b',') {
        let at = entry
            .iter()
            .position(|&byte| byte == b'@')
            .ok_or(WordRefusal::UnknownDriver)?;
        let name = Name::ALL
            .into_iter()
            .find(|name| name.word().as_bytes() == &entry[..at])
            .ok_or(WordRefusal::UnknownDriver)?;
        let slot = found.slot(name);
        if slot.is_some() {
            return Err(WordRefusal::DuplicateDriver);
        }
        *slot = Some(address(&entry[at + 1..]).ok_or(WordRefusal::Address)?);
    }
    let named = |index: usize| found.get(Name::ALL[index]);
    for first in 0..Name::ALL.len() {
        for second in first + 1..Name::ALL.len() {
            if named(first).is_some() && named(first) == named(second) {
                return Err(WordRefusal::SameFunction);
            }
        }
    }
    Ok(found)
}

/// The remapping backend a `dma-contain` boot routes to (src/contain.rs:
/// an IVRS, neither table, or an unreadable root route to AMD-Vi).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    AmdVi,
    Vtd,
}

impl Backend {
    pub fn name(self) -> &'static str {
        match self {
            Backend::AmdVi => "amd-vi",
            Backend::Vtd => "vt-d",
        }
    }
}

impl Name {
    /// Whether the backend supports an explicit containment request.
    /// The VT-d polled console is available only under device trust.
    pub fn supported_on(self, backend: Backend) -> bool {
        // Mutant: an unsupported name is admitted (and then means nothing,
        // or something else, on that backend).
        cfg!(absd_mutant_contain_extended_anywhere)
            || !matches!(
                (self, backend),
                (Name::IntelEth, Backend::AmdVi) | (Name::Xhci, Backend::Vtd)
            )
    }
}

/// Owner ruling 2026-12-04: `nvme@`, `xhci@` and `i219@` are
/// backend-independent syntax. [`parse_named`] reads the same word on every
/// machine; a name the routed backend does not support is refused by name
/// ([`WordRefusal::NotOnBackend`], with the first such name), never read
/// as an unknown driver on one backend and a target on the other. Replaces
/// the provisional OQ-3 `ExtendedNames::OnVtd`.
pub fn admit_names(named: &Named, backend: Backend) -> Result<(), (WordRefusal, Name)> {
    match named
        .targets()
        .find(|(name, _)| !name.supported_on(backend))
    {
        Some((name, _)) => Err((WordRefusal::NotOnBackend, name)),
        None => Ok(()),
    }
}

/// The boot words an extended name needs although [`REFUSED_WORDS`] lists
/// them: each starts the one driver that name contains, and nothing else.
fn started_by_named(named: &Named, word: &[u8]) -> bool {
    named.intel_eth.is_some() && word == b"net-i219"
}

/// [`check_options`] for the extended grammar. A word with no extended name
/// gets exactly [`check_options`]' answer.
pub fn check_named_options(
    named: &Named,
    has: impl Fn(&[u8]) -> bool,
    selected: impl Fn(&[u8]) -> bool,
    disk: crate::disk_select::Disk,
) -> Result<(), WordRefusal> {
    if !named.extended() {
        return check_options(&named.word, has, selected, disk);
    }
    // The base word is a census when only extended drivers are named, so
    // its driver words conflict here exactly as they do for `none`.
    check_options(
        &named.word,
        |word| !started_by_named(named, word) && has(word),
        &selected,
        disk,
    )?;
    if named.intel_eth.is_some() {
        if named.word.rtl8125.is_some() {
            return Err(WordRefusal::Conflict);
        }
        if !selected(b"net-i219") {
            return Err(WordRefusal::NeedsIntelNet);
        }
        if !selected(b"net") && !selected(b"net-probe") {
            return Err(WordRefusal::NeedsNetProbe);
        }
    }
    // `xhci@` and `nvme@` are the AMD-Vi word's: `check_options` above
    // admits keyboard recovery and `nvme-write=` for them, refuses an xHCI
    // without `usb-keyboard`, and refuses an NVMe that is not the disk
    // (`nvme-not-the-disk`; src/block.rs probes it only when no RAM module
    // or AHCI disk is selected).
    Ok(())
}

/// Which function a driver may claim or write in this boot, decided before
/// any claim, configuration write or reset (audit #13: on VT-d the I219
/// probe took the first device it found and reset it before the word was
/// consulted). Outside a contain boot, the planner's choice (`None`: the
/// driver's own search). In one, only the function the word names, and a
/// planner choice that differs is refused; no name, no device.
pub fn target<F: Copy + Eq>(
    contain: bool,
    named: Option<F>,
    chosen: Option<F>,
) -> Result<Option<F>, WordRefusal> {
    // Mutant: the word is consulted after the driver's own search.
    if !contain || cfg!(absd_mutant_contain_target_unconsulted) {
        return Ok(chosen);
    }
    match (named, chosen) {
        (None, _) => Err(WordRefusal::Conflict),
        (Some(named), Some(chosen)) if named != chosen => Err(WordRefusal::Conflict),
        (Some(named), _) => Ok(Some(named)),
    }
}

/// What `dma-contain-inject=` asks of a fixture boot. One reading for both
/// backends (`amdvi_hw::contain::run_inject`, `vtd_contain::run_inject`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Inject {
    /// The containment check, with its forbidden transfer's port retired.
    CheckRetire,
    /// One forbidden transfer by the target: one fault.
    TargetFault,
    /// Forbidden transfers back to back, the fault record never drained
    /// between them, so the unit's own record overflows.
    Overflow,
    /// The AHCI port retired by a pretended timeout.
    PortRetire,
    /// An invalid command to the AMD-Vi unit.
    UnitError,
    /// A kind neither backend knows: read as nothing injected.
    Other,
}

/// The injection `kind` asks for, or `None` outside a fixture build: a
/// production build (`fixture` false, `contain-qemu-fixture` off) never acts
/// on the word, whatever it says, and its boot ends there as AMD-Vi's did.
/// Mutant: the fixture gate is ignored.
pub fn inject(kind: &[u8], fixture: bool) -> Option<Inject> {
    if !fixture && !cfg!(absd_mutant_inject_in_production) {
        return None;
    }
    Some(match kind {
        b"check-retire" => Inject::CheckRetire,
        b"target-fault" => Inject::TargetFault,
        b"overflow" => Inject::Overflow,
        b"port-retire" => Inject::PortRetire,
        b"unit-error" => Inject::UnitError,
        _ => Inject::Other,
    })
}

#[cfg(test)]
mod tests;
