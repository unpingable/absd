//! Foreground PCM class driver for the contained xHCI full-speed OUT slot.

use super::{debug_assert_interrupts_disabled, kernel_lock, serial, xhci};
use absd_kernel::pci_selection::Function;
use absd_kernel::pcm_output::{Backend, Error, Retirement};
use absd_kernel::usb_audio::{self, Packetizer};
use absd_kernel::xhci_iso::{Endpoint, PACKET_BYTES};
use absd_kernel::xhci_slots::Handle;
use core::fmt::Write;

pub fn select(bytes: &[u8]) -> Option<xhci::IsoSelection> {
    let playback = usb_audio::select_full_speed(bytes).ok().flatten()?;
    Some(xhci::IsoSelection {
        endpoint: Endpoint::new(playback.endpoint, playback.max_packet)?,
        set_configuration: playback.set_configuration(),
        set_interface: playback.set_interface(true),
        set_sampling_frequency: playback.set_sampling_frequency(),
    })
}

pub static BACKEND: Backend = Backend {
    init,
    ready,
    underruns: || None,
    submit_foreground: submit,
    retire_foreground: retire,
};

struct Playback {
    handle: Option<Handle>,
    retirement: Retirement,
    generation: Option<u64>,
    frames: u64,
    packets: Packetizer,
}

static mut PLAYBACK: Playback = Playback {
    handle: None,
    retirement: Retirement::new(),
    generation: None,
    frames: 0,
    packets: Packetizer::new(),
};

fn with_playback<T>(f: impl FnOnce(&mut Playback) -> T) -> T {
    debug_assert_interrupts_disabled();
    kernel_lock::assert_bsp_device_access();
    kernel_lock::assert_held(kernel_lock::BSP);
    // All callers hold the BSP lock. The xHCI calls below do not call
    // back into the class driver or release that lock.
    f(unsafe { &mut *core::ptr::addr_of_mut!(PLAYBACK) })
}

fn init(controller: Function) -> Result<(), Error> {
    with_playback(|playback| {
        let status = xhci::iso_out_status().ok_or(Error::Unsupported)?;
        if status.controller != controller {
            return Err(Error::Device);
        }
        playback.handle = Some(status.handle);
        Ok(())
    })
}

fn ready() -> Result<(), Error> {
    with_playback(|playback| {
        let handle = playback.handle.ok_or(Error::Absent)?;
        match xhci::iso_out_status() {
            Some(status) if status.handle == handle => Ok(()),
            _ => Err(Error::Device),
        }
    })
}

fn submit(generation: u64, bytes: &[u8]) -> Result<(), Error> {
    with_playback(|playback| {
        playback.retirement.check(generation)?;
        if playback
            .generation
            .is_some_and(|active| active != generation)
        {
            return Err(Error::Retired);
        }
        let handle = playback.handle.ok_or(Error::Absent)?;
        let status = xhci::iso_out_status().ok_or(Error::Device)?;
        if status.handle != handle {
            return Err(Error::Device);
        }
        playback.packets.submit(bytes, |packets| {
            let count = packets.len() / PACKET_BYTES;
            if status.room < count {
                return Err(Error::Full);
            }
            // Room cannot change while this BSP lock is held. A scheduling
            // refusal leaves the prepared batch unpublished.
            match xhci::submit_iso_out(handle, packets) {
                Ok(0) => Err(Error::Full),
                Ok(accepted) => {
                    assert_eq!(accepted, count);
                    Ok(())
                }
                Err(_) => Err(Error::Device),
            }
        })?;
        if playback.generation.replace(generation).is_none() {
            let _ = writeln!(
                serial::Serial,
                "USB PCM ACTIVE generation={generation} slot={}",
                handle.id()
            );
        }
        playback.frames = playback.frames.saturating_add((bytes.len() / 4) as u64);
        Ok(())
    })
}

fn retire(generation: u64, forced: bool) {
    with_playback(|playback| {
        playback.retirement.retire(generation);
        if playback.generation != Some(generation) {
            return;
        }
        playback.generation = None;
        let discarded = playback.packets.discard();
        let frames = core::mem::take(&mut playback.frames);
        let handle = playback.handle.expect("active USB PCM binding");
        let reason = if forced { "revoked" } else { "lease-ended" };
        if xhci::close_iso_out(handle).is_err() {
            let _ = writeln!(
                serial::Serial,
                "USB PCM RETIRE UNCONFIRMED generation={generation} slot={}",
                handle.id()
            );
            return;
        }
        let _ = writeln!(
            serial::Serial,
            "USB PCM FENCED generation={generation} slot={} reason={reason} submitted_frames={frames} discarded_frames={discarded}",
            handle.id()
        );
    });
}
