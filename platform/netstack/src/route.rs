//! Static IPv4 host configuration and next-hop selection: one on-link
//! subnet, at most one default gateway, no forwarding.

/// A static IPv4 interface. Plain bytes: no engine type crosses this API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Config {
    pub mac: [u8; 6],
    pub address: [u8; 4],
    /// 1..=32, as the reference `absd_net::Stack` accepts.
    pub prefix_len: u8,
    pub gateway: Option<[u8; 4]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Mac,
    Address,
    Prefix,
    Gateway,
    /// A resource bound is zero or beyond its sanity ceiling.
    Limits,
    /// No platform entropy source for the engine's secrets (fail closed).
    Entropy,
}

/// Whether the destination is reached directly or through the gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextHop {
    OnLink([u8; 4]),
    Gateway([u8; 4]),
}

impl NextHop {
    pub fn address(self) -> [u8; 4] {
        match self {
            Self::OnLink(address) | Self::Gateway(address) => address,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError {
    /// Unspecified, loopback, multicast, reserved, broadcast or our own address.
    Unroutable,
    /// Off-link with no gateway configured.
    NoRoute,
}

fn value(address: [u8; 4]) -> u32 {
    u32::from_be_bytes(address)
}

/// Unspecified (0/8), loopback (127/8), multicast and class E (224/3).
pub fn special(address: [u8; 4]) -> bool {
    address[0] == 0 || address[0] == 127 || address[0] >= 224
}

impl Ipv4Config {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.mac[0] & 1 != 0 || self.mac == [0; 6] {
            return Err(ConfigError::Mac);
        }
        if !(1..=32).contains(&self.prefix_len) {
            return Err(ConfigError::Prefix);
        }
        if special(self.address) || self.network_or_broadcast(self.address) {
            return Err(ConfigError::Address);
        }
        if let Some(gateway) = self.gateway
            && (special(gateway) || gateway == self.address || self.network_or_broadcast(gateway))
        {
            return Err(ConfigError::Gateway);
        }
        Ok(())
    }

    pub fn mask(&self) -> u32 {
        u32::MAX << (32 - u32::from(self.prefix_len))
    }

    pub fn on_link(&self, address: [u8; 4]) -> bool {
        value(address) & self.mask() == value(self.address) & self.mask()
    }

    /// The subnet's network or directed-broadcast address.
    pub fn network_or_broadcast(&self, address: [u8; 4]) -> bool {
        if self.prefix_len >= 31 {
            return false;
        }
        let subnet = value(self.address) & self.mask();
        let address = value(address);
        address == subnet || address == subnet | !self.mask()
    }

    /// A destination this host may accept: its own address, limited
    /// broadcast, or the subnet's directed broadcast.
    pub fn accepts(&self, destination: [u8; 4]) -> bool {
        let broadcast = value(self.address) & self.mask() | !self.mask();
        destination == self.address
            || destination == [255; 4]
            || (self.prefix_len < 31 && value(destination) == broadcast)
    }

    /// A source address that could be a real peer's (RFC 1122 3.2.1.3):
    /// never ours, a broadcast, multicast, loopback or unspecified.
    pub fn plausible_source(&self, source: [u8; 4]) -> bool {
        !special(source)
            && source != self.address
            && source != [255; 4]
            && !(self.on_link(source) && self.network_or_broadcast(source))
    }

    /// Next hop for a unicast destination. No forwarding: this is only the
    /// local host's own output route.
    pub fn next_hop(&self, destination: [u8; 4]) -> Result<NextHop, RouteError> {
        if special(destination)
            || destination == [255; 4]
            || destination == self.address
            || (self.on_link(destination) && self.network_or_broadcast(destination))
        {
            return Err(RouteError::Unroutable);
        }
        if self.gateway == Some(destination) || self.on_link(destination) {
            return Ok(NextHop::OnLink(destination));
        }
        self.gateway
            .map(NextHop::Gateway)
            .ok_or(RouteError::NoRoute)
    }

    /// The native datagram grant rule (`absd_net::Stack::datagram_bind`):
    /// nonprivileged local port, nonzero peer port, and a unicast peer this
    /// host can route to. Checked against the reference by a host test.
    pub fn admit_peer(&self, local_port: u16, peer: [u8; 4], peer_port: u16) -> bool {
        local_port >= 1024 && peer_port != 0 && self.next_hop(peer).is_ok()
    }
}
