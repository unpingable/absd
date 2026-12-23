//! Owner-configured /128 IPv6 routing for one exact UDP/TCP peer. The route is
//! configuration, not a grant: only an issued endpoint enables ingress
//! or next-hop ND. Received NA never changes the route or peer authority.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// Unicast router in the configured local prefix, distinct from self.
    pub router: [u8; 16],
    /// One off-link unicast IP, transport port and owner-issued interface scope.
    pub peer: Address,
}
