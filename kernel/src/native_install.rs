//! Binding of the tested installer engine (`absd_kernel::native_installer`)
//! to the existing AHCI/block owner.
//!
//! Physical ABSDINS2 boots discover contained endpoints. Only the selected
//! port or namespace is activated. The question binds its token to a
//! fresh affirmative line. The older named ABSDINS1 pilot is separate.
//!
//! The payload is the Multiboot2 module `absd-install-payload` (S3), found
//! and admitted by `ram_block` like the RAM block module; it is never written.
use crate::{ahci_block, block, contain, nvme, pci, ps2_keyboard, serial, storage_scan, xhci};
use absd_kernel::console_input::{LineSources, Source};
use absd_kernel::native_installer::{
    self as engine, Consent, ConsoleInput, ConsoleLine, Device, Disk, Echo, IoError, Outcome,
    ProtectedPosture, Reidentify, WriteUncertainty,
};
use absd_kernel::stop_authority::Unit;
use core::fmt::Write;

/// The payload module's string in the installer GRUB entry.
pub const PAYLOAD_MODULE: &[u8] = b"absd-install-payload";

struct Target<'a>(Option<ahci_block::InstallerGuard<'a>>, [u64; 4]);

fn block_io_error(error: block::BlockError) -> IoError {
    match error {
        block::BlockError::ContainmentLost => IoError::ContainmentLost,
        block::BlockError::WriteUncertain => IoError::WriteUncertain,
        _ => IoError::Device,
    }
}

/// A mutating NVMe command's failure. Only a refusal before the doorbell
/// proves nothing reached the disk; anything after it is uncertain.
fn nvme_write_error(error: nvme::NvmeError) -> IoError {
    match error {
        nvme::NvmeError::NotSubmitted => IoError::ContainmentLost,
        nvme::NvmeError::Timeout(_) => {
            serial::record_only(|| serial::write("INSTALL DISK TIMEOUT\n"));
            IoError::WriteTimedOut
        }
        _ => IoError::WriteUncertain,
    }
}

fn ahci_io_error(error: ahci_block::AhciError) -> IoError {
    match error {
        ahci_block::AhciError::WriteUncertain => IoError::WriteUncertain,
        ahci_block::AhciError::ContainmentLost => IoError::ContainmentLost,
        _ => IoError::Device,
    }
}

impl Target<'_> {
    fn check(&mut self) -> Result<(), IoError> {
        if let Some(guard) = &mut self.0 {
            contain::poll();
            if guard.path.nvme {
                guard.posture.check_session(
                    storage_scan::available(),
                    guard.path.live(),
                    nvme::session_intact(),
                    || serial::record_only(|| serial::write("INSTALL CONTAINMENT LOST\n")),
                )?;
            } else {
                guard.check(ahci_block::function()).map_err(ahci_io_error)?;
            }
        }
        Ok(())
    }

    /// Service containment after the driver has returned its port borrow.
    /// Even an AHCI success cannot settle a write if containment was lost
    /// while that command could have been active.
    fn completed<T>(&mut self, result: Result<T, IoError>, mutating: bool) -> Result<T, IoError> {
        engine::protected_completion(result, self.check(), mutating)
    }
}

impl Disk for Target<'_> {
    fn read(&mut self, lba: u64, bytes: &mut [u8]) -> Result<(), IoError> {
        self.check()?;
        if let Some(guard) = &mut self.0
            && guard.path.scanned
        {
            let result = if guard.path.nvme {
                nvme::read_sectors(lba, bytes).map_err(|_| IoError::Device)
            } else {
                ahci_block::read_sectors_guarded(lba, bytes, Some(guard)).map_err(ahci_io_error)
            };
            return self.completed(result, false);
        }
        let result = match &mut self.0 {
            Some(guard) => block::read_sectors_guarded(lba, bytes, guard),
            None => block::read_sectors(lba, bytes),
        }
        .map_err(block_io_error);
        self.completed(result, false)
    }
    fn write(&mut self, lba: u64, bytes: &[u8]) -> Result<(), IoError> {
        self.check()?;
        if let Some(guard) = &mut self.0
            && guard.path.scanned
        {
            let result = if guard.path.nvme {
                nvme::write_sectors(lba, bytes).map_err(nvme_write_error)
            } else {
                ahci_block::write_sectors_guarded(lba, bytes, Some(guard)).map_err(ahci_io_error)
            };
            return self.completed(result, true);
        }
        let result = match &mut self.0 {
            Some(guard) => block::write_sectors_guarded(lba, bytes, guard),
            None => block::write_sectors(lba, bytes),
        }
        .map_err(block_io_error);
        self.completed(result, true)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.check()?;
        if let Some(guard) = &mut self.0
            && guard.path.scanned
        {
            let result = if guard.path.nvme {
                nvme::flush().map_err(nvme_write_error)
            } else {
                ahci_block::flush_guarded(Some(guard)).map_err(ahci_io_error)
            };
            return self.completed(result, true);
        }
        let result = match &mut self.0 {
            Some(guard) => block::flush_guarded(guard),
            None => block::flush(),
        }
        .map_err(block_io_error);
        self.completed(result, true)
    }
}
impl Reidentify for Target<'_> {
    fn consent_ticks(&self) -> [u64; 4] {
        self.1
    }
    fn sample_ticks(&self) -> u64 {
        unsafe { core::arch::x86_64::_rdtsc() }
    }
    fn rtc(&self) -> i64 {
        crate::syscalls::installer_rtc()
    }
    fn identity_source(&mut self, source: &'static str) {
        serial::record_only(|| {
            let _ = writeln!(serial::Serial, "INSTALL IDENTITY source={source}");
        });
    }
    fn progress(&mut self, done: u64, total: u64) {
        if (done == 0 || done == total) && self.0.as_ref().is_some_and(|g| g.path.shared()) {
            serial::record_only(|| {
                if done == 0 {
                    serial::write("STACK SAMPLE shared-erase-start\n");
                    crate::report_boot_stack();
                } else {
                    // Do not interrupt table publication for a low margin.
                    // finish_protected checks again after settlement.
                    serial::write("STACK SAMPLE shared-erase-end\n");
                    crate::sample_boot_stack();
                }
            });
        }
        serial::record_only(|| {
            serial::write("INSTALL ERASE ");
            serial::decimal(done / 2048);
            serial::write("/");
            serial::decimal(total / 2048);
            serial::write(" MiB\n");
        });
        if done == 0 {
            serial::user_line("Preparing the disk. Keep the computer on.\n");
        } else if done == total {
            serial::user_line("Installing ABSD and checking the files. Keep the computer on.\n");
        } else {
            let _ = writeln!(
                serial::UserText,
                "Preparing the disk: {}%",
                done * 100 / total
            );
        }
        serial::flush_screen();
    }
    fn begin_session(&mut self) -> Result<bool, IoError> {
        self.check()?;
        if self.0.as_ref().is_some_and(|guard| guard.path.scanned) {
            return self.session_intact();
        }
        Ok(ahci_block::arm_link_session())
    }
    fn session_intact(&mut self) -> Result<bool, IoError> {
        if let Some(guard) = &self.0 {
            guard.path.refresh_peers();
        }
        self.check()?;
        Ok(if self.0.as_ref().is_some_and(|g| g.path.nvme) {
            nvme::session_intact()
        } else {
            ahci_block::link_session_intact()
        })
    }
    fn same_disk(&mut self, device: &Device<'_>) -> Result<bool, IoError> {
        self.check()?;
        if self.0.as_ref().is_some_and(|g| g.path.nvme) {
            let same = nvme::same_namespace(device);
            return self.completed(Ok(same), false);
        }
        let same = ahci_block::identify_again(
            device.serial,
            device.model,
            device.sectors,
            self.0.as_mut(),
        );
        // An ordinary IDENTIFY failure used to be reported as reidentify.
        match self.completed(same.map_err(ahci_io_error), false) {
            Ok(true) if self.0.as_ref().is_some_and(|g| g.path.scanned) => Ok(true),
            Ok(true) => Ok(ahci_block::present_ports() == Some(1)),
            Err(IoError::ContainmentLost) => Err(IoError::ContainmentLost),
            _ => Ok(false),
        }
    }
}

/// The boot words the installer reads.
pub struct Words {
    pub portable_loader: Option<absd_kernel::survey_facts::PortableLoader>,
    pub consent: Option<&'static [u8]>,
    pub overwrite: Option<&'static [u8]>,
    pub write: Option<&'static [u8]>,
    /// `install-payload=`: the payload CRC32 the builder wrote into the
    /// installer's GRUB entries.
    pub payload: Option<&'static [u8]>,
    pub sources: [Option<engine::BootPartition>; 2],
}

/// The consent the line gives, or why it is unusable. Both words, or a
/// malformed one, are refused rather than read as an inspection.
fn consent(words: &Words, contained: bool) -> Result<Consent, &'static str> {
    match (words.consent, words.overwrite) {
        (None, None) => Ok(Consent::None),
        (Some(_), Some(_)) => Err("consent-words"),
        // A contained install is only ever the overwrite policy;
        // `dma_contain` already refused this word, this is the second check.
        (Some(_), None) if contained => Err("consent-words"),
        (Some(word), None) => engine::hex32(word)
            .map(Consent::Blank)
            .ok_or("consent-word"),
        (None, Some(word)) => engine::hex32(word)
            .map(Consent::Overwrite)
            .ok_or("token-word"),
    }
}

fn check_payload(payload: &[u8], words: &Words, contained: bool) -> Result<(), &'static str> {
    if engine::portable(payload) {
        use absd_kernel::survey_facts::PortableLoader;
        if words.portable_loader.is_none() {
            return Err("uefi64-required");
        }
        if words.portable_loader == Some(PortableLoader::Bios) {
            engine::require_bios_loader(payload)?;
        }
        if !contained
            || words.write.is_some()
            || words.consent.is_some()
            || words.overwrite != Some(b"GUIDED")
        {
            return Err("guided-only");
        }
    } else if contained {
        // S1: the selected disk is the payload's. The engine compares the
        // IDENTIFY serial with the payload as well; this ties the boot word to
        // both.
        let serial = engine::payload_serial(payload).ok_or("payload-header")?;
        if words.write != Some(serial) {
            return Err("install-serial");
        }
    }
    // The payload is the one the builder made (review M2): the CRC written
    // into the installer entry must match the module. Required on a contained
    // boot; checked whenever given. A stick read back the same wrong way on
    // every read is refused here, before the token.
    match words.payload.map(engine::hex32) {
        None if contained => return Err("payload-word"),
        None => {}
        Some(None) => return Err("payload-word"),
        Some(Some(crc)) if crc != absd_kernel::gpt::crc32(payload) => {
            return Err("payload-crc");
        }
        Some(Some(_)) => {}
    }
    Ok(())
}

fn install(
    target: &mut Target<'_>,
    payload: &[u8],
    device: Device<'_>,
    consent: Consent,
    setup: &engine::Setup,
    loader: Option<absd_kernel::survey_facts::PortableLoader>,
) -> Outcome {
    let Some(mut lease) = crate::boot_gpt::Lease::take() else {
        return Outcome::Refused("storage-busy");
    };
    engine::install_with_buffers(
        target,
        payload,
        device,
        consent,
        setup,
        loader,
        crate::syscalls::rdrand64,
        &mut lease.get().buffers,
    )
}

fn plan(payload: &[u8], words: &Words, contained: bool) -> Outcome {
    let consent = match consent(words, contained) {
        Ok(consent) => consent,
        Err(reason) => return Outcome::Refused(reason),
    };
    if let Err(reason) = check_payload(payload, words, contained) {
        return Outcome::Refused(reason);
    }
    let Some((identity, unique)) = ahci_block::installer_identity() else {
        return Outcome::Refused("unsupported-target");
    };
    if block::partitioned() || block::backend() != Some(block::Backend::Ahci) {
        return Outcome::Refused("unsupported-target");
    }
    let device = device(&identity, unique);
    let _ = show_plan(&mut Target(None, [0; 4]), payload, &device, contained, true);
    serial::record_only(|| {
        serial::write(match consent {
            Consent::None => "INSTALL POLICY inspect-only; no writes\n",
            Consent::Blank(_) => {
                "INSTALL POLICY blank: consent and identity, then the whole-disk blank check; no writes until complete\n"
            }
            Consent::Overwrite(_) => {
                "INSTALL POLICY overwrite: link session armed, re-IDENTIFY, token recomputed; then erase both install regions, flush, write; any link change ends it\n"
            }
        });
    });
    if !matches!(consent, Consent::None) {
        warn_boot_identity();
    }
    install(
        &mut Target(None, [0; 4]),
        payload,
        device,
        consent,
        &engine::Setup::default(),
        words.portable_loader,
    )
}

pub(crate) fn device(identity: &ahci_block::Identity, unique: bool) -> Device<'_> {
    let at = identity.pci;
    let mut route = [
        at.bus,
        at.device,
        at.function,
        u8::from(identity.namespace.is_some()),
        0,
        0,
        0,
        0,
    ];
    route[4..].copy_from_slice(
        &identity
            .namespace
            .unwrap_or(u32::from(identity.port))
            .to_le_bytes(),
    );
    Device {
        route,
        serial: identity.serial(),
        model: identity.model(),
        sectors: identity.sectors,
        unique,
        writable: identity.writable,
    }
}

fn show_plan(
    target: &mut Target<'_>,
    payload: &[u8],
    device: &Device<'_>,
    contained: bool,
    disclose_token: bool,
) -> Result<(u32, &'static str), &'static str> {
    // Snapshot both labels together before the selected path can be retired.
    let (binding, scope) = if target
        .0
        .as_ref()
        .map_or_else(storage_scan::direct, |g| g.path.direct())
    {
        ("direct", "direct-target")
    } else if target.0.as_ref().is_some_and(|g| g.path.unverified_port()) {
        ("trusted-port", "trusted-port")
    } else if target.0.as_ref().is_some_and(|g| g.path.shared()) {
        ("shared", "shared-target")
    } else if contained {
        ("contained", "protected-target")
    } else {
        ("qemu", "qemu")
    };
    serial::record_only(|| {
        serial::write("INSTALL PLAN serial=");
        serial::write(core::str::from_utf8(device.serial).unwrap_or("?"));
        serial::write(" model=");
        serial::write(core::str::from_utf8(device.model).unwrap_or("?"));
        serial::write(" sectors=");
        serial::decimal(device.sectors);
        serial::write(" payload-crc=");
        serial::hex_digits(u64::from(absd_kernel::gpt::crc32(payload)), 8);
        serial::write(" binding=");
        serial::write(binding);
        serial::write(
            "\nINSTALL LAYOUT esp=2048+524288 state=526336+4194304 backup-gpt=last-33 erase=0-4720639,last-33 rest=untouched\n",
        );
    });
    if device.serial.is_empty() {
        serial::user_line(
            "No disk serial. Local recovery after an unclean shutdown will be unavailable.\n",
        );
    }
    // Reads the identity-bound head and tail without mutating the disk.
    // Inspection retains the token output for scripted installation.
    let token = crate::boot_gpt::Lease::take()
        .ok_or("storage-busy")
        .and_then(|mut lease| {
            engine::token_with_buffer(target, payload, device, &mut lease.get().buffers[0])
        });
    serial::record_only(|| match token {
        Ok(token) if disclose_token => report_token(token),
        Ok(_) => {}
        Err(reason) => {
            serial::write("INSTALL TOKEN unavailable reason=");
            serial::write(reason);
            serial::write("\n");
        }
    });
    token.map(|value| (value, scope))
}

fn report_token(token: u32) {
    let _ = writeln!(
        serial::Serial,
        "INSTALL TOKEN {token:08x} (commit: install-overwrite={token:08x})"
    );
}

pub fn run(
    payload: Result<&'static [u8], &'static str>,
    refusal: Option<engine::storage::Refusal<block::DriverRefusal>>,
    words: Words,
) -> ! {
    let contained = contain::active();
    if let Some(refusal) = engine::storage::terminal_refusal(block::backend().is_some(), refusal) {
        let _ = refusal.write_terminal(&mut serial::Serial);
        finish(Outcome::Refused("storage"), contained, false);
    }
    let outcome = match payload {
        Ok(payload) => plan(payload, &words, contained),
        Err(reason) => {
            serial::record_only(|| {
                serial::write("INSTALL PAYLOAD REFUSED reason=");
                serial::write(reason);
                serial::write("\n");
            });
            Outcome::Refused("payload-module")
        }
    };
    finish(outcome, contained, false)
}

fn finish(outcome: Outcome, contained: bool, check_stack: bool) -> ! {
    if storage_scan::direct() {
        storage_scan::stop_direct();
    } else {
        ahci_block::withdraw_installer_port();
    }
    let outcome = if outcome == Outcome::Installed && !contain::stops_complete() {
        Outcome::Incomplete("device-stop")
    } else {
        outcome
    };
    let status = outcome.status();
    let (label, reason) = match outcome {
        Outcome::Installed => (
            "INSTALLED",
            "flush-readback-complete remove-install-media cold-boot",
        ),
        Outcome::Refused(reason) => ("REFUSED", reason),
        Outcome::Incomplete(reason) => ("INCOMPLETE", reason),
        Outcome::Uncertain(failure) => ("UNCERTAIN", failure.step),
    };
    serial::record_only(|| {
        serial::write("INSTALL ");
        serial::write(label);
        serial::write(" ");
        serial::write(reason);
        serial::write("\n");
        if status == 3 {
            serial::write(
                "INSTALL RECOVERY: restart installer for a fresh install; automatic retry refused\n",
            );
        }
    });
    // Disk readback and this CPU's ability to start FSD are separate.
    const INSTALLED: &str = concat!(
        "ABSD is installed. Remove the installation USB stick or disc.\n",
        "To start ABSD, hold the power button until the computer switches off, then press the power button again.\n",
    );
    let local_boot = status == 0 && crate::syscalls::boot_identity().is_some();
    let message = if !local_boot {
        "Installation complete. Remove the installation media.\nThis computer could not generate a boot identity.\nEnable working RDRAND or start this disk on a compatible computer.\n"
    } else {
        INSTALLED
    };
    if status == 0 {
        serial::record_only(|| serial::write(message));
        if check_stack {
            // A fatal margin check can prevent the final restart prompt.
            serial::user_line("ABSD is installed on the disk.\n");
        }
    } else {
        serial::user_line(match status {
            2 => "Installation stopped. Nothing was written to disk.\n",
            _ => {
                "Installation did not finish. Restart the installer to erase the same disk and start over.\n"
            }
        });
    }
    if check_stack {
        crate::report_boot_stack();
    }
    if status == 0 {
        crate::exit_installed(contained, message, local_boot);
    } else if contained {
        crate::halt_with_verdict(status, "Stopped. Status ")
    }
    // The screen already says how the installation ended.
    serial::stop_reason_shown();
    crate::exit_qemu(status)
}

fn report_uncertain(failure: WriteUncertainty) {
    let _ = failure.explain(serial::UserText);
    serial::record_only(|| {
        let step = failure.step;
        let _ = writeln!(
            serial::Serial,
            "INSTALL EFFECT UNCERTAIN step={step}; target may be partially written; automatic retry refused"
        );
    });
}

pub(crate) const NO_WRITES_THIS_RUN: &str = concat!(
    "This run of the installer has not written to any disk.\n",
    "Listing disks is safe. A disk with no known layout may still contain files.\n",
    "Interrupted ABSD install? It is safe to reinstall on the same disk to start over.\n",
    "Only the disk you choose and confirm will be erased. If unsure, stop.\n",
);

fn finish_protected(
    outcome: Outcome,
    posture: &mut ProtectedPosture,
    uncertain: &mut Option<WriteUncertainty>,
) {
    // Report a committed install and its device-stop result before a fatal
    // stack check can prevent either from reaching the operator.
    let check_stack = storage_scan::requested();
    let check_after_report = check_stack && outcome == Outcome::Installed;
    if check_stack && !check_after_report {
        crate::report_boot_stack();
    }
    match outcome {
        Outcome::Uncertain(failure) => {
            *uncertain = Some(failure);
            posture.set_preflight(Err("write-outcome-uncertain"));
            report_uncertain(failure);
        }
        Outcome::Refused("containment-lost") => {
            serial::record_only(|| serial::write("INSTALL REFUSED containment-lost\n"));
            serial::user_line(
                "The disk connection is no longer safe. Installation stopped. Nothing was written to the disk.\n",
            );
        }
        outcome => finish(outcome, true, check_after_report),
    }
    ahci_block::withdraw_installer_port();
}

fn poll_protected(posture: &mut ProtectedPosture, path: Option<ahci_block::InstallerPath>) -> bool {
    contain::poll();
    let holding = storage_scan::available();
    let lost = posture.observe(holding, path.map(|path| holding && path.live()));
    if lost {
        serial::record_only(|| serial::write("\nINSTALL CONTAINMENT LOST\n"));
    }
    lost
}

type Prepared = (
    &'static [u8],
    ahci_block::Identity,
    bool,
    ahci_block::InstallerPath,
    (u32, &'static str),
);
fn prepare_choice(
    choice: storage_scan::Choice,
    payload: &'static [u8],
    posture: &mut ProtectedPosture,
) -> Result<Prepared, &'static str> {
    if choice.inspected.is_some() || choice.activate().is_none() {
        return Err("disk-changed");
    }
    let path = choice.path;
    let mut target = Target(Some(ahci_block::InstallerGuard { path, posture }), [0; 4]);
    if let Some(crc) = choice.label_crc {
        let mut label = [0; 512];
        if target.read(1, &mut label).is_err() || absd_kernel::gpt::crc32(&label) != crc {
            return Err("disk-changed");
        }
    }
    let token = show_plan(
        &mut target,
        payload,
        &device(&choice.identity, true),
        true,
        false,
    )?;
    Ok((payload, choice.identity, true, path, token))
}

/// Physical media enter here even when the requested containment was
/// refused. The diagnostic loop has no general shell or disk commands.
pub fn run_protected(
    payload: Result<&'static [u8], &'static str>,
    words: Words,
    storage: Result<u64, block::BlockError>,
    containment_refusal: Option<&'static str>,
    refusal: Option<engine::storage::Refusal<block::DriverRefusal>>,
    usb: xhci::InstallerDiscovery,
    portable: bool,
) -> ! {
    use serial::Serial;
    serial::flush_screen();
    if let Some(refusal) = engine::storage::terminal_refusal(block::backend().is_some(), refusal) {
        let _ = refusal.write_terminal(&mut serial::Serial);
    }
    let unit = contain::unit();
    let holding = storage_scan::available();
    let startup_hold_mismatch = unit == Unit::Holding && !holding;
    let path = if holding && storage.is_ok() {
        ahci_block::InstallerPath::current()
    } else {
        None
    };
    let mut posture = ProtectedPosture::new(
        Err("target-not-ready"),
        unit != Unit::Failed || storage_scan::direct(),
    );
    let mut uncertain = None;

    let interactive =
        matches!(words.overwrite, Some(b"GUIDED" | b"TYPETOKEN")) && words.consent.is_none();
    let inventory = portable.then(|| storage_scan::Inventory::scan(None, words.sources));
    if portable {
        crate::report_boot_stack();
    }
    let mut picking = false;
    let mut disk_number = 1;
    let mut prepared = (|| {
        if let Some(list) = &inventory {
            engine::protected_storage(holding, list.count() != 0)?;
            let module = payload.map_err(|_| "payload-module")?;
            if !engine::portable(module) {
                return Err("payload-header");
            }
            check_payload(module, &words, true)?;
            picking = true;
            return Err("choose-disk");
        }
        engine::protected_storage(holding, storage.is_ok())?;
        let path = path.ok_or("storage-binding-refused")?;
        let payload = payload.map_err(|reason| {
            serial::record_only(|| {
                let _ = writeln!(Serial, "INSTALL PAYLOAD REFUSED reason={reason}");
            });
            "payload-module"
        })?;
        check_payload(payload, &words, true)?;
        let (identity, unique) = ahci_block::installer_identity().ok_or("no-block-device")?;
        if block::partitioned() || block::backend() != Some(block::Backend::Ahci) {
            return Err("unsupported-target");
        }
        let mut target = Target(
            Some(ahci_block::InstallerGuard {
                path,
                posture: &mut posture,
            }),
            [0; 4],
        );
        let token = show_plan(
            &mut target,
            payload,
            &device(&identity, unique),
            true,
            !interactive,
        )?;
        Ok((payload, identity, unique, path, token))
    })();

    let path = if portable {
        prepared.ok().map(|p| p.3)
    } else {
        path
    };
    let mut boot_refusal = None;
    posture.set_preflight(prepared.map(|_| ()));
    poll_protected(&mut posture, path);
    serial::record_only(|| {
        if picking {
            serial::write("INSTALL awaiting disk selection\n");
        } else if let Err(reason) = posture.eligibility() {
            let _ = writeln!(Serial, "INSTALL REFUSED {reason}");
        } else if prepared.is_ok() {
            match consent(&words, true) {
                Ok(Consent::None) => serial::write("INSTALL POLICY inspect-only; no writes\n"),
                Ok(Consent::Overwrite(_)) => {
                    serial::write("INSTALL REFUSED attended-confirmation-required\n");
                    boot_refusal = Some("attended-confirmation-required");
                }
                Err("token-word") if interactive => {
                    serial::write(
                        "INSTALL POLICY overwrite requires an explicit yes for the named disk\n",
                    );
                }
                Err(reason) => {
                    let _ = writeln!(Serial, "INSTALL REFUSED {reason}");
                    boot_refusal = Some(reason);
                }
                Ok(Consent::Blank(_)) => unreachable!("protected consent refuses blank policy"),
            }
        }
    });
    let mut keep_port = path.filter(|_| interactive && posture.eligibility().is_ok());
    if keep_port.is_none() {
        ahci_block::withdraw_installer_port();
    }

    let facts = crate::bind::facts();
    let i8042 = facts.is_some_and(|facts| facts.platform.i8042 == Some(true));
    let no_iommu = facts.is_some_and(|facts| {
        use absd_kernel::bind_plan::{Acpi, Ivrs};
        facts.platform.acpi == Acpi::Read
            && facts.platform.ivrs == Ivrs::Absent
            && !facts.platform.dmar
    });
    let uart_detected = serial::uart_present();
    let summarize_target = |posture: &ProtectedPosture| {
        target_summary(
            posture,
            containment_refusal,
            no_iommu,
            startup_hold_mismatch,
            crate::bind::seen() > crate::bind::CAPACITY,
        )
    };
    let mut usb_ready = xhci::installer_keyboards_ready();
    let mut input = ConsoleInput {
        usb: usb_ready != 0,
        ps2: false,
        serial: serial::installer_serial_received(),
    };
    let probe = i8042 || facts.is_some_and(|f| f.platform.legacy_keyboard_probe());
    let mut listening = false;
    if !input.usb && probe {
        ps2_keyboard::initialize_installer();
        listening = ps2_keyboard::progress();
    }
    if let Some(reason) = containment_refusal {
        serial::record_only(|| {
            let _ = writeln!(Serial, "INSTALL CONTAINMENT REFUSED reason={reason}");
        });
        // No controller was tried, so this is the reason for each of them.
        if !storage_scan::available() {
            crate::pci::each(|f| {
                let owner = match crate::pci::read32(f, 8) >> 8 {
                    0x010601 => "ahci",
                    0x010802 => "nvme",
                    _ => return,
                };
                crate::contain::note_disk_refusal(f, Some(owner), format_args!("{reason}"));
            });
        }
    }
    poll_protected(&mut posture, keep_port);
    let mut received = false;
    serial::record_only(|| {
        report_input(input, i8042, usb.detected, uart_detected, received);
        report_status(&prepared, &posture, interactive, containment_refusal);
        if posture.eligibility().is_err() {
            report_devices(true);
        }
        xhci::describe_clock();
        if usb.detected {
            let _ = writeln!(Serial, "USB controllers detected: {}", usb.count);
        }
    });
    xhci::installer_details();

    crate::framebuffer::clear();
    serial::user_line("ABSD Installer\n\n");
    if let Some(list) = &inventory {
        list.show();
        if !picking {
            serial::user_line(summarize_target(&posture));
        }
    } else if posture.eligibility().is_ok()
        && let Ok((_, identity, _, _, _)) = prepared
    {
        serial::user_line("Found ");
        let _ = engine::disk_label(serial::UserText, 1, &device(&identity, true));
    } else {
        serial::user_line(summarize_target(&posture));
    }
    if let Some(reason) = boot_refusal {
        serial::user_line(boot_consent_summary(reason, &words));
    }
    serial::user_line(NO_WRITES_THIS_RUN);
    // The detailed isolation status is on serial. Warn once about the
    // operator's choice to allow devices to access memory.
    if usb.trusted()
        || storage_scan::direct()
        || storage_scan::shared()
        || storage_scan::unverified_port()
    {
        serial::user_line(
            "Some devices may be able to access more memory than ABSD assigns them.\nTo require limits, restart and choose Require device memory protection.\n",
        );
    }
    if !input.usb && !listening {
        describe_missing_usb_keyboard(&usb, no_iommu);
    }
    discard_typeahead();
    if listening && !input.available() {
        serial::user_line(
            "Press Enter on the PS/2 keyboard. If nothing happens, try a USB keyboard.\n",
        );
    }
    if picking {
        let _ = engine::disk_hint(serial::UserText, inventory.as_ref().unwrap().count());
    }
    let mut setup = engine::Setup::default();
    let needs_setup = |prepared: &Result<_, &'static str>| {
        if let Ok((module, identity, unique, _, _)) = *prepared {
            engine::needs_setup(module, &device(&identity, unique)).unwrap_or(true)
        } else {
            false
        }
    };
    let mut attended = needs_setup(&prepared);
    let mut pending = None;
    let mut password: Option<engine::PasswordEntry> = None;
    let mut password_choice: Option<storage_scan::Choice> = None;
    let mut after_cr = None;
    let mut advanced_token = false;
    if !attended
        && keep_port.is_some()
        && posture.eligibility().is_ok()
        && let Ok((_, identity, _, _, (token, _))) = prepared
    {
        offer_erase(&identity, disk_number);
        pending = Some(token);
    }
    // The listening notice invites a first command, including a key
    // that confirms PS/2. No startup or initial offer drain may follow
    // it, even when no input source has responded yet.
    if input.serial {
        serial::user_line("Serial connection ready.\n");
    } else if uart_detected {
        // A UART alone does not tell us the operator has a terminal.
        serial::record_only(|| serial::write("You can also use the serial port.\n"));
    }
    if attended && keep_port.is_some() {
        password = Some(engine::PasswordEntry::default());
    }
    let mut line = ConsoleLine::default();
    let mut consent_ticks = [0; 4];
    let mut line_sources = LineSources::default();
    let mut dropped = serial::input_dropped();
    let mut last_command_refusal = None;
    offer_prompt(input, picking);
    if let Some(entry) = &password {
        password_help();
        serial::user_line(entry.prompt());
    }
    let scanning_since = xhci::ticks();
    let mut last_scan = scanning_since;
    loop {
        let lost = poll_protected(&mut posture, keep_port);
        // A failed entry can leave the plan active without ever enabling
        // translation. Each keyboard still checks its own permission on poll.
        // Once a unit came up, loss of its hold must fence all USB input.
        let ready = if !contain::unit_up() || contain::installer_holds() {
            let now = xhci::ticks();
            if xhci::installer_watching()
                && now.wrapping_sub(last_scan)
                    >= absd_kernel::xhci_ring::scan_interval(now.wrapping_sub(scanning_since))
            {
                xhci::retry_installer_keyboards();
                last_scan = xhci::ticks();
            }
            xhci::keyboard_progress();
            xhci::installer_keyboards_ready()
        } else {
            0
        };
        let lost_sources = usb_ready & !ready;
        if lost_sources != 0 {
            serial::purge_installer_input(lost_sources);
            if after_cr.is_some_and(|s: Source| s.usb_bit() & lost_sources != 0) {
                after_cr = None;
            }
        }
        let discarded_line = line_sources.affected(lost_sources);
        if discarded_line {
            line = ConsoleLine::default();
            line_sources = LineSources::default();
        }
        if lost || lost_sources != 0 {
            if pending.take().is_some() && !lost {
                serial::user_line(
                    "\nA keyboard disconnected. Type install to review your choices again.\n",
                );
            }
            if password.is_some() {
                password = Some(engine::PasswordEntry::default());
                line_sources = LineSources::default();
            }
        }
        let usb_changed = usb_ready != ready;
        let redraw =
            lost || lost_sources != 0 || (usb_ready == 0 && ready != 0 && !input.available());
        if lost_sources != 0 {
            serial::report_keyboard_loss(ready);
        }
        if usb_changed {
            let was_available = input.available();
            let usb_gained = ready & !usb_ready != 0;
            usb_ready = ready;
            input.usb = ready != 0;
            if !input.usb {
                describe_missing_usb_keyboard(&usb, no_iommu);
            } else if usb_gained && !was_available {
                serial::report_keyboard_gain();
            }
            if !input.usb && probe && !listening {
                ps2_keyboard::initialize_installer();
                listening = ps2_keyboard::progress();
            }
            serial::record_only(|| {
                report_input(input, i8042, usb.detected, uart_detected, received);
            });
            if !was_available && input.available() && password.is_none() {
                serial::user_line("\nReady. Type help to see your choices.\n");
            }
        }
        if listening {
            ps2_keyboard::progress();
        }
        if lost {
            if let Some(failure) = uncertain {
                report_uncertain(failure);
            } else {
                serial::user_line(summarize_target(&posture));
            }
            serial::record_only(|| {
                report_status(&prepared, &posture, interactive, containment_refusal)
            });
        }
        if discarded_line && input.available() && password.is_none() {
            serial::user_line("Enter the command again.\n");
        }
        if redraw && let Some(entry) = &password {
            if lost || lost_sources != 0 {
                let _ = writeln!(serial::UserText, "\n{}", engine::PASSWORD_INTERRUPTED);
            }
            serial::user_line(entry.prompt());
            for _ in 0..entry.masked_len() {
                serial::user_byte(b'*');
            }
        } else if (redraw || discarded_line) && input.available() {
            command_prompt(picking);
            for &byte in line.visible() {
                serial::user_byte(byte);
            }
        }
        let total_dropped = serial::input_dropped();
        if total_dropped != dropped {
            if let Some(entry) = &mut password {
                entry.interrupt();
            } else {
                line.invalidate();
            }
            pending = None;
        }
        // Process releases and loss before repeating. A missing clock
        // or a disrupted input stream cancels the hold.
        match crate::shutdown_milliseconds() {
            Some(now) if !lost && lost_sources == 0 && dropped == total_dropped => {
                serial::repeat_held(now, ready);
            }
            _ => serial::repeat_held(0, 0),
        }
        dropped = total_dropped;
        let raw = serial::take_installer_input();
        let key = if let Some(entry) = &mut password {
            entry.poll_key(raw, after_cr, xhci::ticks())
        } else {
            raw
        };
        let Some((source, byte)) = key else {
            if raw.is_some() {
                after_cr = None;
                continue;
            }
            // Enter and leave with IF clear for the BSP input pumps.
            xhci::installer_idle();
            continue;
        };
        let paired_lf = after_cr == Some(source) && byte == b'\n';
        after_cr = (byte == b'\r').then_some(source);
        if paired_lf {
            continue;
        }
        // Retain timing only, never input bytes. A fresh yes and its
        // terminator replace all four samples.
        consent_ticks.rotate_left(1);
        consent_ticks[3] = unsafe { core::arch::x86_64::_rdtsc() };
        xhci::installer_consumed(source.installer_mask());
        if !line_sources.include(source) {
            if let Some(entry) = &mut password {
                entry.interrupt();
            } else {
                line.invalidate();
            }
            pending = None;
        }
        if !received {
            received = true;
            serial::record_only(|| serial::write("\nINSTALL INPUT RECEIVED\n"));
        }
        let prompted = input.available();
        if input.confirm_ps2(listening, source) {
            serial::record_only(|| {
                serial::write("\nThe PS/2 keyboard is responding.\n");
                report_input(input, i8042, usb.detected, uart_detected, received);
            });
            if !prompted && password.is_none() {
                offer_prompt(input, picking);
            }
        }
        if source == Source::Serial && !input.serial {
            let already_prompted = input.available();
            input.serial = true;
            serial::record_only(|| {
                report_input(input, i8042, usb.detected, uart_detected, received);
            });
            if !already_prompted && password.is_none() {
                serial::user_line("\nSerial connection ready.\n");
                offer_prompt(input, picking);
            }
        }
        if let Some(entry) = &mut password {
            if entry.cancelled_by(byte) {
                password = None;
                pending = None;
                line_sources = LineSources::default();
                discard_typeahead();
                serial::user_line("\nPassword setup cancelled.\n");
                if password_choice.take().is_some() {
                    picking = true;
                    attended = false;
                    inventory
                        .as_ref()
                        .expect("picker requires inventory")
                        .show();
                    serial::user_line(
                        "Enter the number of the disk where you want to install ABSD.\n",
                    );
                }
                serial::user_line(setup.cancel_password(picking));
                command_prompt(picking);
                continue;
            }
            if matches!(byte, 3 | 21) {
                for _ in 0..entry.masked_len() {
                    echo(Echo::Erase);
                }
                if entry.clear() {
                    let _ = writeln!(serial::UserText, "\n{}", engine::PASSWORD_INTERRUPTED);
                    serial::user_line(entry.prompt());
                    line_sources = LineSources::default();
                }
                continue;
            }
            if !matches!(byte, b'\r' | b'\n') {
                echo(entry.edit(byte));
                continue;
            }
            serial::user_line("\n");
            let identity = password_choice.map_or_else(
                || prepared.expect("selected disk").1,
                |choice| choice.identity,
            );
            let result = entry.submit(&mut setup, || {
                serial::user_line("Setting the password. Please wait.\n");
                engine::password_salt(
                    &device(&identity, true),
                    consent_ticks,
                    crate::syscalls::installer_rtc(),
                    crate::syscalls::rdrand64,
                )
            });
            // Keep both entries on the same input source. A failed
            // pair may be retried from any available keyboard or UART.
            if result != Ok(false) {
                line_sources = LineSources::default();
            }
            if let Err(reason) = result {
                let _ = writeln!(serial::UserText, "{reason}");
            }
            if result == Ok(true) {
                password = None;
                if let Some(choice) = password_choice.take() {
                    prepared =
                        prepare_choice(choice, payload.expect("checked payload"), &mut posture);
                    posture.set_preflight(prepared.map(|_| ()));
                    if let Ok((_, _, _, path, _)) = prepared {
                        keep_port = Some(path);
                    }
                    if posture.eligibility().is_err() {
                        ahci_block::withdraw_installer_port();
                        keep_port = None;
                        serial::user_line(
                            "This disk is no longer available. Restart to check the disks again.\n",
                        );
                    } else {
                        serial::record_only(|| {
                            serial::write(
                                "INSTALL POLICY overwrite requires an explicit yes for the named disk\n",
                            );
                            report_status(&prepared, &posture, interactive, containment_refusal);
                        });
                    }
                }
                if keep_port.is_some()
                    && posture.eligibility().is_ok()
                    && let Ok((_, identity, _, _, (token, _))) = prepared
                {
                    offer_setup(&setup, &identity, disk_number);
                    pending = Some(token);
                } else {
                    serial::user_line(summarize_target(&posture));
                }
                command_prompt(picking);
            } else {
                serial::user_line(entry.prompt());
            }
            continue;
        }
        match byte {
            b'\r' | b'\n' => {
                if line.command() != Some(b"") {
                    serial::user_line("\n");
                    if let Some(command) = line.command() {
                        if picking {
                            pending = None;
                        }
                        match command {
                            pick if picking
                                && (engine::selection_digits(pick).is_some()
                                    || pick.starts_with(b"token ")) =>
                            {
                                let list = inventory.as_ref().expect("picker requires inventory");
                                let advanced = pick.strip_prefix(b"token ");
                                if let Some((index, choice)) = engine::disk_number(
                                    advanced
                                        .or_else(|| engine::selection_digits(pick))
                                        .unwrap_or_default(),
                                    list.count(),
                                )
                                .and_then(|i| list.choose(i).map(|c| (i, c)))
                                {
                                    disk_number = index + 1;
                                    advanced_token = advanced.is_some();
                                    picking = false;
                                    discard_typeahead();
                                    let module = payload.expect("checked payload");
                                    if advanced.is_none()
                                        && engine::needs_setup(
                                            module,
                                            &device(&choice.identity, true),
                                        )
                                        .unwrap_or(true)
                                    {
                                        attended = true;
                                        password_choice = Some(choice);
                                        password = Some(engine::PasswordEntry::default());
                                        password_help();
                                        serial::user_line(password.as_ref().unwrap().prompt());
                                        line = ConsoleLine::default();
                                        line_sources = LineSources::default();
                                        continue;
                                    }
                                    prepared = prepare_choice(choice, module, &mut posture);
                                    posture.set_preflight(prepared.map(|_| ()));
                                    if let Ok((_, identity, _, path, (token, _))) = prepared
                                        && posture.eligibility().is_ok()
                                    {
                                        keep_port = Some(path);
                                        serial::record_only(|| {
                                            serial::write(
                                                "INSTALL POLICY overwrite requires an explicit yes for the named disk\n",
                                            );
                                            report_status(
                                                &prepared,
                                                &posture,
                                                interactive,
                                                containment_refusal,
                                            );
                                        });
                                        attended = needs_setup(&prepared);
                                        if attended {
                                            let _ = setup.describe_login(serial::UserText);
                                        } else {
                                            offer_erase(&identity, disk_number);
                                            pending = Some(token);
                                        }
                                    } else {
                                        serial::record_only(|| {
                                            report_status(
                                                &prepared,
                                                &posture,
                                                interactive,
                                                containment_refusal,
                                            )
                                        });
                                        serial::user_line(
                                            "This disk is no longer available. Restart to check the disks again.\n",
                                        );
                                        ahci_block::withdraw_installer_port();
                                    }
                                } else {
                                    let _ = engine::disk_hint(serial::UserText, list.count());
                                }
                            }
                            cmd if attended
                                && ((advanced_token && cmd.starts_with(b"part"))
                                    || cmd.starts_with(b"hostname ")
                                    || cmd.starts_with(b"net ")
                                    || cmd.starts_with(b"gateway ")
                                    || cmd == b"offline") =>
                            {
                                pending = None;
                                let result = setup.edit(cmd);
                                if let Err(reason) = result {
                                    let _ = writeln!(serial::UserText, "{reason}");
                                }
                                if !setup.ready() {
                                    let _ = setup.describe_login(serial::UserText);
                                } else if keep_port.is_some() && posture.eligibility().is_ok() {
                                    let (_, identity, _, _, (token, _)) =
                                        prepared.expect("selected disk");
                                    offer_setup(&setup, &identity, disk_number);
                                    pending = Some(token);
                                } else {
                                    serial::user_line(
                                        "Type install to review your choices again.\n",
                                    );
                                }
                            }
                            b"devices" | b"install" if picking => {
                                let list = inventory.as_ref().unwrap();
                                list.show();
                                xhci::installer_details();
                                if !input.usb {
                                    describe_missing_usb_keyboard(&usb, no_iommu);
                                }
                                let _ = engine::disk_hint(serial::UserText, list.count());
                            }
                            b"help" => {
                                serial::user_line("Commands: help, devices, why, written, exit\n");
                                serial::user_line(
                                    "Type written to check whether this run wrote to disk.\n",
                                );
                                if picking {
                                    serial::user_line(
                                        "Type 1 or install 1 to select disk 1. Type devices or install to list disks.\nSelection does not erase a disk. For advanced setup, type token and the disk number.\n",
                                    );
                                } else if posture.eligibility().is_err() {
                                    serial::user_line(
                                        "Type why to see what stopped installation.\n",
                                    );
                                } else if interactive {
                                    serial::user_line(
                                        "Type install to review your choices or no to cancel.\n",
                                    );
                                } else {
                                    serial::user_line(
                                        "Restart and choose Install ABSD to begin.\n",
                                    );
                                }
                            }
                            b"devices" => {
                                if let Some(list) = &inventory {
                                    list.show();
                                }
                                serial::record_only(|| report_devices(false));
                                xhci::installer_details();
                                describe_usb_keyboard(input.usb, &usb, no_iommu);
                            }
                            command @ (b"why" | b"written" | b"alibi") => {
                                if let Some(failure) = uncertain {
                                    report_uncertain(failure);
                                } else {
                                    serial::user_line(summarize_target(&posture));
                                    if let Some(reason) = boot_refusal {
                                        serial::user_line(boot_consent_summary(reason, &words));
                                    } else if !interactive && posture.eligibility().is_ok() {
                                        serial::user_line(
                                            "You can only inspect disks here. Restart and choose Install ABSD to begin.\n",
                                        );
                                    }
                                }
                                if received {
                                    serial::user_line("Input is working.\n");
                                }
                                let report_posture = || {
                                    report_input(
                                        input,
                                        i8042,
                                        usb.detected,
                                        uart_detected,
                                        received,
                                    );
                                    report_status(
                                        &prepared,
                                        &posture,
                                        interactive,
                                        containment_refusal,
                                    );
                                    if posture.eligibility().is_err() {
                                        report_devices(true);
                                    }
                                };
                                if matches!(command, b"written" | b"alibi") {
                                    if uncertain.is_none() {
                                        serial::user_line(NO_WRITES_THIS_RUN);
                                        serial::record_only(|| {
                                            serial::write("INSTALL EFFECT no-commit-attempted\n");
                                        });
                                    }
                                    serial::record_only(report_posture);
                                } else {
                                    serial::record_only(|| {
                                        report_posture();
                                        if let Some(reason) = boot_refusal {
                                            let _ = writeln!(Serial, "INSTALL REFUSED {reason}");
                                        }
                                        if uncertain.is_none()
                                            && let Some(reason) = last_command_refusal
                                        {
                                            let _ = writeln!(
                                                Serial,
                                                "INSTALL COMMAND REFUSED {reason}"
                                            );
                                        }
                                        if !interactive
                                            && posture.eligibility().is_ok()
                                            && let Ok((_, _, _, _, (token, _))) = prepared
                                        {
                                            report_token(token);
                                        }
                                    });
                                }
                            }
                            b"exit" => {
                                if let Some(failure) = uncertain {
                                    crate::halt_with_verdict(
                                        Outcome::Uncertain(failure).status(),
                                        "Restart the installer to start over. Status ",
                                    );
                                }
                                if keep_port.is_some() {
                                    ahci_block::withdraw_installer_port();
                                }
                                crate::exit_qemu(0);
                            }
                            b"no" if pending.is_some() => {
                                pending = None;
                                serial::user_line(
                                    "Installation cancelled. Type install to review your choices again.\n",
                                );
                            }
                            b"install" | b"yes" => {
                                if poll_protected(&mut posture, keep_port) {
                                    pending = None;
                                    serial::record_only(|| {
                                        report_status(
                                            &prepared,
                                            &posture,
                                            interactive,
                                            containment_refusal,
                                        )
                                    });
                                }
                                let ready = keep_port.is_some() && posture.eligibility().is_ok();
                                let consent = if uncertain.is_some() {
                                    Err("write-outcome-uncertain")
                                } else if posture.qualification_refusal()
                                    == Some("containment-lost")
                                {
                                    Err("containment-lost")
                                } else if !ready {
                                    Err("target-not-ready")
                                } else if attended
                                    && !setup.ready()
                                    && !advanced_token
                                    && command == b"install"
                                {
                                    password = Some(engine::PasswordEntry::default());
                                    Ok(Consent::None)
                                } else if attended && !setup.ready() {
                                    let _ = setup.describe_login(serial::UserText);
                                    Err("local-enrollment-required")
                                } else if command == b"install" {
                                    let (_, identity, _, _, (token, _)) =
                                        prepared.expect("ready requires a prepared target");
                                    if attended {
                                        offer_setup(&setup, &identity, disk_number);
                                    } else {
                                        offer_erase(&identity, disk_number);
                                    }
                                    pending = Some(token);
                                    Ok(Consent::None)
                                } else {
                                    engine::console_consent(command, pending.take())
                                };
                                match consent {
                                    Ok(Consent::None) => {}
                                    Ok(token) => {
                                        let (payload, identity, unique, path, _) =
                                            prepared.expect("consent requires a prepared target");
                                        finish_protected(
                                            install(
                                                &mut Target(
                                                    Some(ahci_block::InstallerGuard {
                                                        path,
                                                        posture: &mut posture,
                                                    }),
                                                    consent_ticks,
                                                ),
                                                payload,
                                                device(&identity, unique),
                                                token,
                                                &setup,
                                                words.portable_loader,
                                            ),
                                            &mut posture,
                                            &mut uncertain,
                                        );
                                        keep_port = None;
                                        serial::record_only(|| {
                                            report_status(
                                                &prepared,
                                                &posture,
                                                interactive,
                                                containment_refusal,
                                            )
                                        });
                                    }
                                    Err("write-outcome-uncertain") => {
                                        report_uncertain(uncertain.expect("write outcome latched"));
                                    }
                                    Err(reason) => {
                                        refuse_command(&mut last_command_refusal, reason);
                                    }
                                }
                            }
                            _ => {
                                pending = None;
                                refuse_command(&mut last_command_refusal, "unknown-command");
                            }
                        }
                    } else {
                        pending = None;
                        refuse_command(&mut last_command_refusal, "invalid-or-truncated-line");
                    }
                    if let Some(entry) = &password {
                        password_help();
                        serial::user_line(entry.prompt());
                    } else {
                        command_prompt(picking);
                    }
                }
                line = ConsoleLine::default();
                line_sources = LineSources::default();
            }
            _ => echo(line.edit(byte)),
        }
    }
}

fn echo(action: Echo) {
    match action {
        Echo::None => {}
        Echo::Byte(byte) => serial::user_byte(byte),
        Echo::Erase => serial::user_line("\x08 \x08"),
    }
}

fn discard_typeahead() {
    let uart = serial::uart_present();
    engine::discard_offer_input(
        || {
            // Refresh the polling tick and admit IRQ1/COM1. The ordinary
            // keyboard pumps still enforce their own custody and loss rules.
            xhci::installer_idle();
            if !contain::unit_up() || contain::installer_holds() {
                xhci::keyboard_progress();
            }
            ps2_keyboard::progress();
        },
        || {
            // Back on the BSP with IRQs masked, include pending UART bytes.
            if uart {
                unsafe { serial::drain_input() };
            }
            while serial::take_installer_input().is_some() {}
        },
    );
}

fn offer_setup(setup: &engine::Setup, identity: &ahci_block::Identity, number: usize) {
    let _ = setup.describe(serial::UserText);
    let _ = setup.describe_login(serial::UserText);
    offer_erase(identity, number);
}

fn warn_boot_identity() {
    // Public disk names can use the timing fallback. FSD cannot.
    if crate::syscalls::boot_identity().is_none() {
        serial::user_line(
            "Warning: This computer could not generate a boot identity.\nABSD needs working RDRAND for local login and SSH.\nContinue only to prepare a disk for a compatible computer.\n",
        );
    }
}

fn offer_erase(identity: &ahci_block::Identity, number: usize) {
    serial::user_line("Install ABSD on ");
    let _ = engine::disk_label(serial::UserText, number, &device(identity, true));
    if identity.serial().is_empty() {
        storage_scan::show_location(serial::UserText, identity);
        serial::user_line(
            "Check this connection. ABSD cannot tell if an identical disk has replaced this one.\n",
        );
    }
    let _ = engine::describe_erase(serial::UserText, identity.sectors);
    serial::user_line(
        "Documents keeps bounded file history after edits and deletion.\nUse versions status to inspect limits or versions purge FILE to remove history.\n",
    );
    warn_boot_identity();
    // Drain the same bounded number of input pumps as at startup,
    // including keys queued while describing the target. Once the
    // question is visible, even the first byte belongs to the reply.
    discard_typeahead();
    let _ = writeln!(
        serial::UserText,
        "Type yes to erase disk {number} and install ABSD."
    );
}

fn boot_consent_summary(reason: &str, words: &Words) -> &'static str {
    match reason {
        "consent-words" => protected_blank_consent_summary(words.overwrite.is_some()),
        "consent-word" => "The startup settings are invalid. Restart and choose Install ABSD.\n",
        "token-word" => {
            "This startup option needs eight digits or lowercase letters a to f. Restart and choose Install ABSD.\n"
        }
        _ => "Restart and choose Install ABSD to confirm the disk in person.\n",
    }
}

pub fn protected_blank_consent_summary(has_overwrite: bool) -> &'static str {
    if has_overwrite {
        "Conflicting erase options. Restart and choose Install ABSD.\n"
    } else {
        "This option is only for blank disks. Restart and choose Install ABSD.\n"
    }
}

fn refuse_command(last_refusal: &mut Option<&'static str>, reason: &'static str) {
    *last_refusal = Some(reason);
    serial::user_line(match reason {
        "invalid-or-truncated-line" => {
            "That command was too long or contained an invalid character. Enter it again or type 'help'.\n"
        }
        "unknown-command" => "Unknown command. Type help to see your choices.\n",
        "target-not-ready" => {
            "There is no current erase question. Type install to review your choices or why for details.\n"
        }
        "containment-lost" => {
            "Installation stopped because the disk connection is no longer safe.\n"
        }
        _ => "That command is unavailable. Type help to see your choices.\n",
    });
}

fn target_summary(
    posture: &ProtectedPosture,
    containment_refusal: Option<&str>,
    no_iommu: bool,
    startup_hold_mismatch: bool,
    inventory_overflow: bool,
) -> &'static str {
    match posture.eligibility() {
        Ok(()) => "The selected disk is ready.\n",
        Err("uefi64-required") => {
            "Restart in 64-bit UEFI mode or use installation media that supports BIOS.\n"
        }
        Err("bios-loader-template" | "bios-loader-truncated") => {
            "This copy of ABSD cannot start in BIOS mode. Check the installation media.\n"
        }
        Err("choose-disk") => {
            "Pick a disk number before confirming. Type 'devices' to repeat the list.\n"
        }
        Err("containment-lost") if startup_hold_mismatch => {
            "The installer could not check whether the disk can access other parts of memory.\n"
        }
        Err("containment-lost") => {
            "The disk connection changed. Restart to check the disk again.\n"
        }
        Err("no-block-device: storage-binding-refused") if inventory_overflow => {
            "Too many PCI functions for ABSD to check every disk safely.\nReduce the number of PCI devices and restart.\n"
        }
        Err("no-block-device: storage-binding-refused") if no_iommu && storage_scan::strict() => {
            "This computer did not provide the required memory limits for devices. Restart and choose Install ABSD if you accept installing without those limits.\n"
        }
        Err(_) if posture.qualification_refusal() == Some("containment-unavailable") => {
            match containment_refusal {
                Some("beyond-plan") => "The storage controller is unsupported in this setup.\n",
                Some("inherited-master") => {
                    "A device is still using memory needed to access the disk safely.\n"
                }
                _ => "The installer could not limit which memory the disk controller can access.\n",
            }
        }
        Err("no-block-device" | "unsupported-target") => "No installable disk was found.\n",
        Err(
            "no-block-device: storage-binding-refused"
            | "storage-binding-refused"
            | "disk-identity"
            | "install-serial",
        ) => "The installer could not identify the selected disk.\n",
        Err(
            "payload-module" | "payload-header" | "payload-word" | "payload-crc"
            | "payload-trailing" | "record-count" | "record-header" | "record-length"
            | "record-range",
        ) => "The installation files are missing or damaged.\n",
        Err("target-not-ready") => "The installer could not finish checking the disk.\n",
        Err(_) => "Installation is unavailable. Check the disk and installation media.\n",
    }
}

fn describe_usb_keyboard(ready: bool, usb: &xhci::InstallerDiscovery, no_iommu: bool) {
    if ready {
        serial::user_line("USB keyboard input is available.\n");
    } else {
        describe_missing_usb_keyboard(usb, no_iommu);
    }
}

fn describe_missing_usb_keyboard(usb: &xhci::InstallerDiscovery, no_iommu: bool) {
    let reason = match usb.refusal {
        Some("xhci-containment-required" | "unit-unavailable" | "xhci-vtd-trust-required")
            if no_iommu =>
        {
            serial::user_line(
                "In this mode the installer needs to limit which memory USB devices can access. Restart and choose Install ABSD if you accept using USB without those limits.\n",
            );
            return;
        }
        Some("xhci-containment-required" | "unit-unavailable") => {
            "The installer could not limit which memory the USB controller can access."
        }
        Some("xhci-vtd-trust-required") => "This USB controller requires the trusted device mode.",
        Some("xhci-vtd-unplanned") => "VT-d setup did not select this USB controller.",
        Some("xhci-bus-master-active") => "The USB controller still has memory access enabled.",
        Some("shared-requester") => "The USB controller cannot be isolated from another device.",
        Some("sibling-boot-display") => "The USB controller cannot be isolated from the display.",
        Some("not-named" | "xhci-not-named" | "xhci-binding-refused") => {
            "The installer does not support this USB controller."
        }
        Some("controller-limit") => "There are more USB controllers than the installer can use.",
        Some("xhci-startup-failed") => "The installer could not start the USB keyboard.",
        Some(_) => "The installer cannot use this USB controller safely.",
        None if xhci::installer_watching() => {
            serial::user_line(
                "No supported USB keyboard was found. Try another port or keyboard.\n",
            );
            return;
        }
        None => "No supported USB keyboard was found.",
    };
    serial::user_line(reason);
    serial::user_line(" Try a round-plug (PS/2) keyboard, or restart and try another USB port.\n");
}

fn password_help() {
    serial::user_line(
        "Local login: operator. You will type the password twice.\n\
         A phrase with spaces works. Use printable ASCII.\n\
         Backspace deletes a character. Ctrl-U clears this line. Esc cancels.\n\
         You will review the disk before confirming erasure.\n",
    );
}

fn command_prompt(picking: bool) {
    if picking {
        serial::user_line("Select disk number | ");
    }
    serial::user_line("install> ");
}

fn offer_prompt(input: ConsoleInput, picking: bool) {
    if input.available() {
        serial::user_line("\nReady. Type help to see your choices.\n");
        command_prompt(picking);
    }
}

fn report_input(input: ConsoleInput, i8042: bool, xhci: bool, uart: bool, received: bool) {
    let ConsoleInput { ps2, usb, serial } = input;
    let i8042 = i8042 || ps2_keyboard::live();
    let confirmed = usb && xhci::installer_usb_responded();
    let _ = writeln!(
        serial::Serial,
        "INSTALL INPUT i8042-detected={i8042} xhci-detected={xhci} uart-detected={uart} ps2-attached={ps2} usb-attached={confirmed} serial-attached={serial} usb-polling={usb} received={received}"
    );
    if usb && !confirmed && !ps2 && !serial {
        serial::write("INSTALL USB waiting for a key\n");
    } else if input.available() {
        let _ = writeln!(
            serial::Serial,
            "BOOTABLE yes scope=installer-console ps2={ps2} serial={serial} usb={confirmed}"
        );
    } else {
        serial::write("BOOTABLE no reason=installer-input-unavailable\n");
    }
}

fn report_status(
    prepared: &Result<Prepared, &'static str>,
    posture: &ProtectedPosture,
    interactive: bool,
    refusal: Option<&str>,
) {
    use serial::Serial;
    match posture.eligibility() {
        Ok(()) => {
            if let Ok((_, _, _, _, (_, scope))) = prepared {
                let mode = if interactive {
                    "consent=required"
                } else {
                    "mode=inspect-only"
                };
                let _ = writeln!(Serial, "INSTALLABLE yes scope={scope} {mode}");
            } else {
                serial::write("INSTALLABLE no reason=storage-binding-refused\n");
            }
        }
        Err("choose-disk") => serial::write("INSTALLABLE pending disk selection\n"),
        Err(reason) => {
            let _ = writeln!(Serial, "INSTALLABLE no reason={reason}");
        }
    }
    match posture.qualification_refusal() {
        Some("containment-unavailable") => {
            let _ = writeln!(
                Serial,
                "QUALIFIED no reason=containment-unavailable detail={}",
                refusal.unwrap_or("unit-not-holding"),
            );
        }
        Some(reason) => {
            let _ = writeln!(Serial, "QUALIFIED no reason={reason}");
        }
        None if storage_scan::unverified_port() => {
            serial::write("QUALIFIED no reason=unverified-port\n")
        }
        None if storage_scan::shared() => serial::write("QUALIFIED no reason=shared-requester\n"),
        None if storage_scan::direct() => {
            serial::write("QUALIFIED no reason=device-isolation-unavailable\n")
        }
        None => serial::write("QUALIFIED unknown reason=full-qualification-not-assessed\n"),
    }
}

fn report_devices(masters_only: bool) {
    use serial::Serial;
    let Some(facts) = crate::bind::facts() else {
        serial::write("INSTALL DEVICES unavailable reason=no-facts\n");
        return;
    };
    let unit = crate::acpi_boot::planned_iommu_function();
    let _ = writeln!(
        Serial,
        "INSTALL DEVICES shown={} seen={} filter={}",
        facts.functions.len(),
        crate::bind::seen(),
        if masters_only { "masters" } else { "all" },
    );
    for f in facts.functions {
        let live = pci::bus_master(f.at);
        if masters_only && !f.bus_master_as_found && !live {
            continue;
        }
        let role = if unit == Some(f.at) {
            "amd-vi-unit"
        } else if absd_kernel::bind_admit::is_display(f.class) {
            "display"
        } else {
            "pci-function"
        };
        let _ = writeln!(
            Serial,
            "PCI {:02x}:{:02x}.{:x} {:04x}:{:04x} class={:06x} bme={}/{} {role}",
            f.at.bus,
            f.at.device,
            f.at.function,
            f.vendor,
            f.device,
            f.class,
            u8::from(f.bus_master_as_found),
            u8::from(live),
        );
    }
}
