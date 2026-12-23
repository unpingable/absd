//! Portable console. Probe one hub tier synchronously, one control transfer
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
    pub(super) fn hub_read<const N: usize>(
        &mut self,
        slot: u8,
        request: u64,
    ) -> Result<[u8; N], XhciError> {
        self.ownership_holds()?;
        self.portable_control_in(slot, request, N as u16)?;
        let data = self.control_data().cast::<u8>();
        Ok(core::array::from_fn(|i| unsafe {
            core::ptr::read_volatile(data.add(i))
        }))
    }

    fn hub_status(&mut self, slot: u8, port: u8) -> Result<u32, XhciError> {
        Ok(u32::from_le_bytes(self.hub_read(
            slot,
            hid::setup(0xa3, 0, 0, u16::from(port), 4),
        )?))
    }

    fn hub_feature(
        &mut self,
        slot: u8,
        port: u8,
        feature: u16,
        set: bool,
    ) -> Result<(), XhciError> {
        self.keyboard_control_none(
            slot,
            hid::setup(0x23, if set { 3 } else { 1 }, feature, u16::from(port), 0),
        )
    }

    fn hub_reset(
        &mut self,
        slot: u8,
        port: u8,
        hub: Hub,
        initial: u32,
    ) -> Result<Option<u8>, XhciError> {
        if initial & 9 != 1 {
            return Ok(None);
        }
        self.stage("hub port reset");
        if initial & (1 << 20) != 0 {
            self.hub_feature(slot, port, C_PORT_RESET, false)?;
        }
        self.hub_feature(slot, port, PORT_RESET, true)?;
        for _ in 0..50 {
            delay(10)?;
            let status = self.hub_status(slot, port)?;
            if status & 9 != 1 {
                return Ok(None);
            }
            if status & (1 << 20) != 0 && status & 16 == 0 {
                self.hub_feature(slot, port, C_PORT_RESET, false)?;
                delay(10)?;
                return Ok(hub.speed(self.hub_status(slot, port)? as u16));
            }
        }
        self.stage("hub reset timeout");
        Ok(None)
    }

    pub(super) fn scan_hub(&mut self, slot: u8, root: u8, speed: u8) -> Result<(), XhciError> {
        self.stage("hub configuration");
        let cfg = self.hub_read::<9>(slot, rules::get_descriptor_setup(2, 0, 9))?;
        if cfg[0] != 9 || cfg[1] != 2 || cfg[5] == 0 || cfg[4] == 0 {
            return Ok(());
        }
        self.keyboard_control_none(slot, hid::setup(0, 9, u16::from(cfg[5]), 0, 0))?;
        self.stage("hub descriptor");
        let kind = if speed == rules::SPEED_SUPER {
            0x2a00
        } else {
            0x2900
        };
        let prefix = self.hub_read::<7>(slot, hid::setup(0xa0, 6, kind, 0, 7))?;
        let Some(hub) = Hub::parse(speed, &prefix) else {
            self.stage("unsupported hub");
            return Ok(());
        };
        self.stage("hub context");
        let input = self.input_context();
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
                rules::control(rules::TRB_CONFIGURE_ENDPOINT) | (u32::from(slot) << 24),
            ],
            true,
        )?;
        if hub.superspeed() {
            self.stage("set hub depth");
            self.keyboard_control_none(slot, hid::setup(0x20, 12, 0, 0, 0))?;
        }
        self.stage("hub power");
        for port in 1..=hub.ports {
            if hub.needs_power(self.hub_status(slot, port)?) {
                self.hub_feature(slot, port, PORT_POWER, true)?;
            }
        }
        delay(hub.power_ms + 100)?;
        self.poll_hub(LiveHub {
            root,
            slot,
            hub,
            ep0: self.portable_ep0,
            addressed: 0,
        })
    }

    pub(super) fn poll_hub(&mut self, mut live: LiveHub) -> Result<(), XhciError> {
        let LiveHub {
            root, slot, hub, ..
        } = live;
        self.active_slot = slot;
        self.portable_ep0 = live.ep0;
        self.route = Route::default();
        self.hubs[usize::from(slot - 1)] = Some(live);
        display::update(self.function, |r| {
            r.stage = "hub scan";
            r.port = root;
            r.hub = true;
        });
        for port in 1..=hub.ports {
            display::update(self.function, |r| r.child = port);
            let initial = self.hub_status(slot, port)?;
            let bit = 1 << port;
            if initial & (1 << 16) != 0 || initial & 1 == 0 {
                self.retire_inputs(root, Some(port))?;
            }
            if initial & (1 << 16) != 0 {
                self.hub_feature(slot, port, 16, false)?;
                live.addressed &= !bit;
            }
            if initial & 1 == 0 {
                live.addressed &= !bit;
                continue;
            }
            if live.addressed & bit != 0 {
                continue;
            }
            if self.retirement_pending() {
                continue;
            }
            if self.occupied.count_ones() >= u32::from(self.slots()) {
                self.stage("slot limit");
                continue;
            }
            let Some(child_speed) = self.hub_reset(slot, port, hub, initial)? else {
                continue;
            };
            let Some(route) = hub.child(slot, port, child_speed) else {
                continue;
            };
            let parent = self.portable_ep0;
            let parent_slot = self.active_slot;
            self.active_slot = 0;
            let (child, _, desc) = match self.address(root, child_speed, route) {
                Ok(found) => found,
                Err(error) if Self::device_failure(&error) => {
                    self.retire_failed_device(error)?;
                    self.portable_ep0 = parent;
                    self.active_slot = parent_slot;
                    self.route = Route::default();
                    live.addressed |= bit;
                    continue;
                }
                Err(error) => return Err(error),
            };
            display::device(self.function, root, port, child_speed, desc);
            let supported = match self.configure_inputs(child, root, child_speed) {
                Ok(supported) => supported,
                Err(error) if Self::device_failure(&error) => {
                    self.retire_failed_device(error)?;
                    self.portable_ep0 = parent;
                    self.active_slot = parent_slot;
                    self.route = Route::default();
                    live.addressed |= bit;
                    continue;
                }
                Err(error) => return Err(error),
            };
            if desc.class == 9 || !supported {
                self.stage("unsupported child");
                self.ownership_holds()?;
                self.portable_disable_slot(child)?;
            }
            live.addressed |= bit;
            self.portable_ep0 = parent;
            self.active_slot = slot;
            self.route = Route::default();
        }
        live.ep0 = self.portable_ep0;
        self.hubs[usize::from(slot - 1)] = Some(live);
        Ok(())
    }
}
