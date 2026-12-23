//! The complete IPv4 forwarding table for one lease. The interface's own
//! connected prefix is implicit. Explicit gateway host routes consume slots.
use super::managed::Refusal;

type Ip = [u8; 4];
pub const CAPACITY: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Route {
    pub network: Ip,
    pub prefix: u8,
    pub via: Ip,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Routes {
    entries: [Route; CAPACITY],
    len: usize,
}

fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

fn network(address: Ip, prefix: u8) -> Ip {
    (u32::from_be_bytes(address) & mask(prefix)).to_be_bytes()
}

pub(crate) fn usable(address: Ip, prefix: u8, ip: Ip) -> bool {
    let net = network(address, prefix);
    !matches!(ip[0], 0 | 127 | 224..=255)
        && (prefix >= 31
            || (ip != net && u32::from_be_bytes(ip) != u32::from_be_bytes(net) | !mask(prefix)))
}

impl Routes {
    pub fn entries(&self) -> &[Route] {
        &self.entries[..self.len]
    }

    pub fn gateway(&self) -> Option<Ip> {
        self.entries().iter().find(|r| r.prefix == 0).map(|r| r.via)
    }

    pub fn best(&self, destination: Ip) -> Option<Route> {
        self.entries()
            .iter()
            .filter(|r| network(destination, r.prefix) == r.network)
            .max_by_key(|r| r.prefix)
            .copied()
    }

    fn push(&mut self, route: Route) -> Result<(), Refusal> {
        if let Some(old) = self
            .entries()
            .iter()
            .find(|r| r.network == route.network && r.prefix == route.prefix)
        {
            return if *old == route {
                Ok(())
            } else {
                Err(Refusal::BadRoutes)
            };
        }
        *self
            .entries
            .get_mut(self.len)
            .ok_or(Refusal::TooManyRoutes)? = route;
        self.len += 1;
        Ok(())
    }

    pub(super) fn lease(
        address: Ip,
        prefix: u8,
        router: Option<Ip>,
        classless: Option<&[u8]>,
    ) -> Result<Self, Refusal> {
        let mut table = Self::default();
        let mut add = |route: Route| {
            if route.via == address {
                return Err(Refusal::RouterIsOurAddress);
            }
            if !usable(address, prefix, route.via) {
                return Err(Refusal::InvalidRouter);
            }
            if network(route.via, prefix) != network(address, prefix) {
                table.push(Route {
                    network: route.via,
                    prefix: 32,
                    via: route.via,
                })?;
            }
            table.push(route)
        };
        if let Some(mut bytes) = classless {
            if bytes.is_empty() {
                return Err(Refusal::BadRoutes);
            }
            while let Some((&width, rest)) = bytes.split_first() {
                let count = usize::from(width).div_ceil(8);
                if width > 32 || rest.len() < count + 4 {
                    return Err(Refusal::BadRoutes);
                }
                let mut dest = [0; 4];
                dest[..count].copy_from_slice(&rest[..count]);
                let mut via = rest[count..count + 4].try_into().unwrap();
                bytes = &rest[count + 4..];
                if via == [0; 4] {
                    // RFC 3442 local subnet exception. We can represent
                    // individual on-link hosts, not extra link networks.
                    if width != 32 {
                        return Err(Refusal::OnLinkSubnet);
                    }
                    via = dest;
                }
                add(Route {
                    network: network(dest, width),
                    prefix: width,
                    via,
                })?;
            }
        } else if let Some(via) = router {
            add(Route {
                via,
                ..Route::default()
            })?;
        }
        Ok(table)
    }
}
