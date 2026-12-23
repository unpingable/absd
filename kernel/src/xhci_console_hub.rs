//! Boot only. Probe one hub tier synchronously, one control transfer
//! at a time. The hub and its child have distinct DCBAA entries, output
//! contexts and EP0 rings. The parent stays addressed while the child runs.
use super::*;
use absd_kernel::usb_hub::Hub;

const PORT_POWER: u16 = 8;
const PORT_RESET: u16 = 4;
const C_PORT_RESET: u16 = 20;

pub(super) fn delay(ms: u64) -> Result<(), XhciError> {
    let start = ticks();
    while ticks().wrapping_sub(start) <= ms {
        wait_tick()?;
    }
    Ok(())
}

impl Controller {
    fn console_hub_read<const N: usize>(
        &mut self,
        slot: SlotHandle,
        request: u64,
    ) -> Result<[u8; N], XhciError> {
        self.ownership_holds()?;
        self.control_in(slot, request, N as u16)?;
        let data = page(self.slot_pages(slot)?.data) as *const u8;
        Ok(core::array::from_fn(|i| unsafe {
            core::ptr::read_volatile(data.add(i))
        }))
    }

    fn console_hub_status(&mut self, slot: SlotHandle, port: u8) -> Result<u32, XhciError> {
        Ok(u32::from_le_bytes(self.console_hub_read(
            slot,
            hid::setup(0xa3, 0, 0, u16::from(port), 4),
        )?))
    }

    fn console_hub_feature(
        &mut self,
        slot: SlotHandle,
        port: u8,
        feature: u16,
        set: bool,
    ) -> Result<(), XhciError> {
        self.control_none(
            slot,
            hid::setup(0x23, if set { 3 } else { 1 }, feature, u16::from(port), 0),
        )
    }

    fn console_hub_reset(
        &mut self,
        slot: SlotHandle,
        port: u8,
        hub: Hub,
    ) -> Result<Option<u8>, XhciError> {
        let initial = self.console_hub_status(slot, port)?;
        if initial & 9 != 1 {
            return Ok(None);
        }
        serial::write("USB hub port reset\n");
        if initial & (1 << 20) != 0 {
            self.console_hub_feature(slot, port, C_PORT_RESET, false)?;
        }
        if initial & (1 << 16) != 0 {
            self.console_hub_feature(slot, port, 16, false)?;
        }
        self.console_hub_feature(slot, port, PORT_RESET, true)?;
        for _ in 0..50 {
            delay(10)?;
            let status = self.console_hub_status(slot, port)?;
            if status & 9 != 1 {
                return Ok(None);
            }
            if status & (1 << 20) != 0 && status & 16 == 0 {
                self.console_hub_feature(slot, port, C_PORT_RESET, false)?;
                delay(10)?;
                return Ok(hub.speed(self.console_hub_status(slot, port)? as u16));
            }
        }
        serial::write("USB hub reset timeout\n");
        Ok(None)
    }

    pub(super) fn console_scan_hub(
        &mut self,
        slot: SlotHandle,
        root: u8,
        speed: u8,
    ) -> Result<Option<(u8, SlotHandle, Keyboard)>, XhciError> {
        serial::write("USB hub configuration\n");
        let cfg = self.console_hub_read::<9>(slot, rules::get_descriptor_setup(2, 0, 9))?;
        if cfg[0] != 9 || cfg[1] != 2 || cfg[5] == 0 || cfg[4] == 0 {
            return Ok(None);
        }
        self.control_none(slot, hid::setup(0, 9, u16::from(cfg[5]), 0, 0))?;
        serial::write("USB hub descriptor\n");
        let kind = if speed == rules::SPEED_SUPER {
            0x2a00
        } else {
            0x2900
        };
        let prefix = self.console_hub_read::<7>(slot, hid::setup(0xa0, 6, kind, 0, 7))?;
        let Some(hub) = Hub::parse(speed, &prefix) else {
            serial::write("USB unsupported hub\n");
            return Ok(None);
        };
        serial::write("USB hub context\n");
        let input = self.dma_page(DmaPage::InputContext);
        zero(input);
        unsafe {
            core::ptr::write_volatile(self.context(input, 0, 1), 1);
            for (index, value) in hub.context(root, speed).into_iter().enumerate() {
                core::ptr::write_volatile(self.context(input, 1, index as u64), value);
            }
        }
        self.ownership_holds()?;
        self.command(
            [
                page(input) as u32,
                (page(input) >> 32) as u32,
                0,
                rules::control(rules::TRB_CONFIGURE_ENDPOINT) | (u32::from(slot.id()) << 24),
            ],
            true,
        )?;
        if hub.superspeed() {
            serial::write("USB set hub depth\n");
            self.control_none(slot, hid::setup(0x20, 12, 0, 0, 0))?;
        }
        serial::write("USB hub power\n");
        for port in 1..=hub.ports {
            let power = if hub.superspeed() { 1 << 9 } else { 1 << 8 };
            if self.console_hub_status(slot, port)? & (power | 8) == 0 {
                self.console_hub_feature(slot, port, PORT_POWER, true)?;
            }
        }
        delay(hub.power_ms + 100)?;
        serial::write("USB hub scan\n");
        for port in 1..=hub.ports {
            let Some(child_speed) = self.console_hub_reset(slot, port, hub)? else {
                continue;
            };
            let Some(route) = hub.child(slot.id(), port, child_speed) else {
                continue;
            };
            let (child, address, desc) = match self.address_console(root, child_speed, route) {
                Ok(found) => found,
                Err(error) if Self::device_failure(&error) => continue,
                Err(error) => return Err(error),
            };
            let supported =
                match self.device_binding(child, child_speed, Some(Input::Keyboard), false, None) {
                    Ok(supported) => supported,
                    Err(error) if Self::device_failure(&error) => {
                        self.disable_slot(child)?;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
            if desc.class != 9
                && Input::Keyboard.accepts_device(desc)
                && let Some(Binding::Keyboard(keyboard)) = supported
            {
                if let Err(error) = self
                    .boot_hid_configure(child, root, child_speed, keyboard, Input::Keyboard)
                    .and_then(|_| self.bind_slot(child, root, address, slots::Class::Keyboard))
                {
                    if Self::device_failure(&error) {
                        self.disable_slot(child)?;
                        continue;
                    }
                    return Err(error);
                }
                let _ = writeln!(
                    serial::Serial,
                    "USB keyboard on hub root={root} child={port}"
                );
                return Ok(Some((root, child, keyboard)));
            }
            self.ownership_holds()?;
            self.disable_slot(child)?;
        }
        Ok(None)
    }
}
