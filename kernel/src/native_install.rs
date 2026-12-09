//! Binding of the tested installer engine (`absd_kernel::native_installer`)
//! to the existing AHCI/block owner.
//!
//! Two bindings, one engine:
//! - QEMU (no `dma-contain`): the #143 pilot. The disk must be QEMU's, since
//!   only an emulated disk is served writable outside containment.
//! - Physical (Igner install plan seam S1): a containment boot that
//!   `dma_contain::check_boot` admitted, so the AHCI target is exactly
//!   Igner's controller and `ahci-write=` names the one disk. Here the policy
//!   is always the consent-bound overwrite, `ahci-write=` must name the
//!   payload's serial, and the boot ends in a halt that keeps the verdict on
//!   the screen (Igner has no UART).
//!
//! The payload is the Multiboot2 module `absd-install-payload` (S3), found
//! and admitted by `ram_block` like the RAM block module; it is never written.
use crate::{ahci_block, block, contain, serial};
use absd_kernel::native_installer::{
    self as engine, Consent, Device, Disk, IoError, Outcome, Reidentify,
};

/// The payload module's string in the installer GRUB entry.
pub const PAYLOAD_MODULE: &[u8] = b"absd-install-payload";

struct Target;
impl Disk for Target {
    fn read(&mut self, lba: u64, bytes: &mut [u8]) -> Result<(), IoError> {
        block::read_sectors(lba, bytes).map_err(|_| IoError)
    }
    fn write(&mut self, lba: u64, bytes: &[u8]) -> Result<(), IoError> {
        block::write_sectors(lba, bytes).map_err(|_| IoError)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        block::flush().map_err(|_| IoError)
    }
}
impl Reidentify for Target {
    fn progress(&mut self, done: u64, total: u64) {
        serial::write("INSTALL ERASE ");
        serial::decimal(done / 2048);
        serial::write("/");
        serial::decimal(total / 2048);
        serial::write(" MiB (do not power off before the final INSTALL line)\n");
        serial::flush_screen();
    }
    fn begin_session(&mut self) -> bool {
        ahci_block::arm_link_session()
    }
    fn session_intact(&mut self) -> bool {
        ahci_block::link_session_intact()
    }
    fn same_disk(&mut self, device: &Device<'_>) -> bool {
        matches!(
            ahci_block::identify_again(device.serial, device.model, device.sectors),
            Ok(true)
        ) && ahci_block::present_ports() == Some(1)
    }
}

/// The boot words the installer reads.
pub struct Words {
    pub consent: Option<&'static [u8]>,
    pub overwrite: Option<&'static [u8]>,
    pub write: Option<&'static [u8]>,
    /// `install-payload=`: the payload CRC32 the builder wrote into the
    /// installer's GRUB entries.
    pub payload: Option<&'static [u8]>,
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

fn plan(payload: &[u8], words: &Words, contained: bool) -> Outcome {
    let consent = match consent(words, contained) {
        Ok(consent) => consent,
        Err(reason) => return Outcome::Refused(reason),
    };
    if contained {
        // S1: the selected disk is the payload's. The engine compares the
        // IDENTIFY serial with the payload as well; this ties the boot word to
        // both.
        match (engine::payload_serial(payload), words.write) {
            (Some(serial), Some(write)) if serial == write => {}
            _ => return Outcome::Refused("install-serial"),
        }
    }
    // The payload is the one the builder made (review M2): the CRC written
    // into the installer entry must match the module. Required on a contained
    // boot; checked whenever given. A stick read back the same wrong way on
    // every read is refused here, before the token.
    match words.payload.map(engine::hex32) {
        None if contained => return Outcome::Refused("payload-word"),
        None => {}
        Some(None) => return Outcome::Refused("payload-word"),
        Some(Some(crc)) if crc != absd_kernel::gpt::crc32(payload) => {
            return Outcome::Refused("payload-crc");
        }
        Some(Some(_)) => {}
    }
    let Some((identity, unique)) = ahci_block::installer_identity() else {
        return Outcome::Refused("unsupported-target");
    };
    if block::partitioned() || block::backend() != Some(block::Backend::Ahci) {
        return Outcome::Refused("unsupported-target");
    }
    let device = Device {
        serial: identity.serial(),
        model: identity.model(),
        sectors: identity.sectors,
        unique,
        writable: block::writable(),
    };
    serial::write("INSTALL PLAN serial=");
    serial::write(core::str::from_utf8(identity.serial()).unwrap_or("?"));
    serial::write(" model=");
    serial::write(core::str::from_utf8(identity.model()).unwrap_or("?"));
    serial::write(" sectors=");
    serial::decimal(identity.sectors);
    serial::write(" payload-crc=");
    serial::hex_digits(u64::from(absd_kernel::gpt::crc32(payload)), 8);
    serial::write(if contained {
        " binding=contained"
    } else {
        " binding=qemu"
    });
    serial::write(
        "\nINSTALL LAYOUT esp=2048+524288 state=526336+4194304 backup-gpt=last-33 erase=0-4720639,last-33 rest=untouched\n",
    );
    // The token is printed by every boot that can compute it, so the owner
    // reads it off the inspect screen. Computing it reads LBA 0..2048 and the
    // last 33 sectors, nothing else, and writes nothing.
    match engine::token(&mut Target, payload, &device) {
        Ok(token) => {
            serial::write("INSTALL TOKEN ");
            serial::hex_digits(u64::from(token), 8);
            serial::write(" (commit: install-overwrite=");
            serial::hex_digits(u64::from(token), 8);
            serial::write(")\n");
        }
        Err(reason) => {
            serial::write("INSTALL TOKEN unavailable reason=");
            serial::write(reason);
            serial::write("\n");
        }
    }
    serial::write(match consent {
        Consent::None => "INSTALL POLICY inspect-only; no writes\n",
        Consent::Blank(_) => {
            "INSTALL POLICY blank: consent and identity, then the whole-disk blank check; no writes until complete\n"
        }
        Consent::Overwrite(_) => {
            "INSTALL POLICY overwrite: link session armed, re-IDENTIFY, token recomputed; then erase both install regions, flush, write; any link change ends it\n"
        }
    });
    engine::install(&mut Target, payload, device, consent)
}

pub fn run(payload: Result<&'static [u8], &'static str>, words: Words) -> ! {
    let contained = contain::active();
    let outcome = match payload {
        Ok(payload) => plan(payload, &words, contained),
        Err(reason) => {
            serial::write("INSTALL PAYLOAD REFUSED reason=");
            serial::write(reason);
            serial::write("\n");
            Outcome::Refused("payload-module")
        }
    };
    let (label, reason, status) = match outcome {
        Outcome::Installed => (
            "INSTALLED",
            "flush-readback-complete remove-install-media cold-boot",
            0,
        ),
        Outcome::Refused(reason) => ("REFUSED", reason, 2),
        Outcome::Incomplete(reason) => ("INCOMPLETE", reason, 3),
    };
    serial::write("INSTALL ");
    serial::write(label);
    serial::write(" ");
    serial::write(reason);
    serial::write("\n");
    if status == 3 {
        serial::write(
            "INSTALL RECOVERY: keep media and disk; inspect offline; automatic retry refused\n",
        );
    }
    // The port is retired before any halt: engine stopped, bus mastering
    // off, the contained exposure retired.
    ahci_block::withdraw_installer_port();
    if contained {
        crate::halt_with_verdict(
            status,
            match status {
                0 => "INSTALL INSTALLED: remove the media, power off, cold boot. code=",
                2 => "INSTALL REFUSED: nothing was written. code=",
                _ => "INSTALL INCOMPLETE: keep disk and media, do not retry. code=",
            },
        )
    }
    crate::exit_qemu(status)
}
