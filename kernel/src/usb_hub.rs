//! One hub tier. Keep the default (single TT) alternate setting on USB2
//! high-speed hubs. The SuperSpeed companion is a separate USB device.
#[derive(Clone, Copy, Debug)]
pub struct Hub {
    pub ports: u8,
    pub power_ms: u64,
    parent_speed: u8,
    think: u32,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Route {
    pub port: u8,
    tt: u32,
}

impl Route {
    pub fn context(self, root: u8, speed: u8, entries: u8) -> [u32; 3] {
        [
            (u32::from(entries) << 27) | (u32::from(speed) << 20) | u32::from(self.port),
            u32::from(root) << 16,
            self.tt,
        ]
    }
}

impl Hub {
    /// Seven byte common prefix of the USB 2 / SuperSpeed hub descriptors.
    pub fn parse(speed: u8, prefix: &[u8]) -> Option<Self> {
        let [length, kind, ports, characteristics, _, power, _, ..] = *prefix else {
            return None;
        };
        if !matches!((speed, kind, length), (1 | 3, 0x29, 9..) | (4, 0x2a, 12..))
            || !(1..=15).contains(&ports)
        {
            return None;
        }
        Some(Self {
            ports,
            power_ms: u64::from(power) * 2,
            parent_speed: speed,
            think: if speed == 3 {
                u32::from((characteristics >> 5) & 3)
            } else {
                0
            },
        })
    }
    pub fn needs_power(self, status: u32) -> bool {
        let power = if self.superspeed() { 1 << 9 } else { 1 << 8 };
        status & (power | 8) == 0
    }

    pub fn superspeed(self) -> bool {
        self.parent_speed == 4
    }
    pub fn context(self, root: u8, speed: u8) -> [u32; 3] {
        let mut words = Route::default().context(root, speed, 1);
        words[0] |= 1 << 26;
        words[1] |= u32::from(self.ports) << 24;
        words[2] = self.think << 16;
        words
    }
    pub fn child(self, slot: u8, port: u8, speed: u8) -> Option<Route> {
        if slot == 0
            || port == 0
            || port > self.ports
            || !matches!((self.parent_speed, speed), (1, 1 | 2) | (3, 1..=3) | (4, 4))
        {
            return None;
        }
        let tt = if self.parent_speed == 3 && speed <= 2 {
            u32::from(slot) | (u32::from(port) << 8)
        } else {
            0
        };
        Some(Route { port, tt })
    }
    /// wPortStatus: connected, enabled, powered, no overcurrent or reset.
    pub fn speed(self, status: u16) -> Option<u8> {
        if status & 0x1b != 3 {
            return None;
        }
        if self.superspeed() {
            return (status & 0x1fe0 == 0x200).then_some(4);
        }
        match status & 0x704 {
            0x100 => Some(1),
            0x300 => Some(2),
            0x500 if self.parent_speed == 3 => Some(3),
            _ => None,
        }
    }
}

#[cfg(test)]
mod hub_tests {
    use super::*;
    #[test]
    fn installer_hub_power_is_independent_of_overcurrent() {
        for (speed, kind, bit) in [(1, 0x29, 8), (4, 0x2a, 9)] {
            let h = Hub::parse(speed, &[12, kind, 4, 0, 0, 10, 0]).unwrap();
            assert!(h.needs_power(0));
            assert!(!h.needs_power(8));
            assert!(!h.needs_power(1 << bit));
            assert!(h.needs_power(1 << (17 - bit)));
        }
    }

    #[test]
    fn route_and_single_tt_follow_the_physical_port() {
        let h = Hub::parse(3, &[9, 0x29, 4, 0x60, 0, 10, 0]).unwrap();
        assert_eq!(
            h.context(2, 3),
            [
                (1 << 27) | (1 << 26) | (3 << 20),
                (4 << 24) | (2 << 16),
                3 << 16
            ]
        );
        for speed in 1..=2 {
            let route = h.child(1, 4, speed).unwrap();
            assert_eq!(
                route.context(2, speed, 5),
                [(5 << 27) | (u32::from(speed) << 20) | 4, 2 << 16, 0x401]
            );
        }
        assert_eq!(h.child(1, 3, 3).unwrap().tt, 0);
        assert!(h.child(1, 5, 1).is_none());
        assert!(h.child(1, 0, 1).is_none());
        assert!(h.child(1, 1, 4).is_none());
    }
    #[test]
    fn hub_power_and_reset_require_a_live_port() {
        let fs = Hub::parse(1, &[11, 0x29, 8, 0, 0, 15, 0]).unwrap();
        assert_eq!(fs.power_ms, 30);
        assert_eq!(fs.speed(0x303), Some(2));
        assert_eq!(fs.speed(0x103), Some(1));
        assert_eq!(fs.speed(0x503), None);
        for state in [0, 3, 0x101, 0x10b, 0x113, 0x703] {
            assert_eq!(fs.speed(state), None);
        }
        let ss = Hub::parse(4, &[12, 0x2a, 8, 0, 0, 10, 0]).unwrap();
        assert_eq!(ss.speed(0x203), Some(4));
        assert_eq!(ss.speed(0x2c3), None);
        assert_eq!(ss.child(1, 7, 4).unwrap().tt, 0);
        assert!(Hub::parse(4, &[9, 0x29, 2, 0, 0, 10, 0]).is_none());
        assert!(Hub::parse(4, &[12, 0x2a, 16, 0, 0, 10, 0]).is_none());
        assert!(Hub::parse(3, &[9, 0x29, 0, 0, 0, 10, 0]).is_none());
        assert!(Hub::parse(2, &[9, 0x29, 1, 0, 0, 10, 0]).is_none());
    }
}
