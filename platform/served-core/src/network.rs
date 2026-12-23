//! Plain console summary from the NIC owner and the configuration owner.

use crate::config_owner::{Owner, Phase};
use absd_fsd::net_status::Dhcp;
use absd_net::{
    Carrier,
    router::{Answer, Probe},
    serve::Ipv4State,
};

#[derive(Default)]
pub struct Network {
    live: Option<(Carrier, bool, Option<Ipv4State>)>,
    probe: Probe,
    inactive_reason: Option<&'static str>,
    dhcp: Option<Dhcp>,
    /// When automatic IPv4 was first seen acquiring, in boot milliseconds.
    acquiring_since: Option<u64>,
    /// Why the network's last offered address was not used, in plain words.
    refusal: Option<&'static str>,
}

/// How long a lease in progress is described as pending. Beyond this the
/// summary reports no address, as it does for a refused or failed lease.
const ACQUIRING_REPORT_MS: u64 = 60_000;

impl Network {
    pub fn local_only(offline: bool, has_nic: bool) -> Self {
        let inactive_reason = match (offline, has_nic) {
            (true, _) => Some("turned off by configuration"),
            (false, false) => Some("no usable network card available at boot"),
            (false, true) => None,
        };
        Self {
            inactive_reason,
            ..Self::default()
        }
    }

    #[cfg(target_os = "absd")]
    pub fn with_probe(probe: Probe) -> Self {
        Self {
            probe,
            ..Self::default()
        }
    }

    #[cfg(target_os = "absd")]
    pub fn stop_probe(&self) {
        self.probe.bind(None);
    }

    #[cfg(target_os = "absd")]
    pub fn sample(
        &mut self,
        watch: &absd_net::NetWatch,
        stack: &impl absd_net::serve::Host,
        lease: Option<(Dhcp, u64)>,
        probing: bool,
        refusal: Option<&'static str>,
    ) {
        self.observe_refusal(refusal);
        self.observe_dhcp(lease.map(|(phase, _)| phase), absd_runtime::boot_millis());
        // DHCP explicitly withdrew its binding. An ambiguous engine reading
        // while bound is different and stays unknown.
        let ip = if !matches!(lease, Some((_, 0))) {
            stack.effective_ipv4()
        } else {
            Some(Ipv4State {
                address: [0; 4],
                prefix: 0,
                gateway: None,
            })
        };
        self.observe(watch.carrier(), watch.disabled(), ip, probing);
    }

    /// A refusal that ends (a new offer is being taken) restarts the sixty
    /// seconds of pending wording, so a good lease after long refusals still
    /// reads "Getting an address" while its conflict check runs.
    fn observe_refusal(&mut self, refusal: Option<&'static str>) {
        if self.refusal.is_some() && refusal.is_none() {
            self.acquiring_since = None;
        }
        self.refusal = refusal;
    }

    /// `acquiring` is true only while automatic IPv4 is discovering, probing
    /// or waiting to install a first lease. A refusal, conflict, expiry,
    /// lost link and static or absent addressing are all false.
    fn observe_dhcp(&mut self, phase: Option<Dhcp>, now: u64) {
        self.dhcp = phase;
        match (phase == Some(Dhcp::Acquiring), self.acquiring_since) {
            (true, None) => self.acquiring_since = Some(now),
            (false, _) => self.acquiring_since = None,
            (true, Some(_)) => {}
        }
    }

    fn observe(&mut self, carrier: Carrier, disabled: bool, ip: Option<Ipv4State>, probing: bool) {
        self.live = Some((carrier, disabled, ip));
        if probing && carrier == Carrier::Up && !disabled {
            self.probe.bind(ip);
        } else {
            self.probe.bind(None);
        }
    }

    pub fn describe(&self, owner: &Owner, now: u64) -> String {
        let link = match self.live {
            None => self.inactive_reason.unwrap_or("service unavailable"),
            Some((_, true, _)) => "disabled",
            Some((Carrier::Up, false, _)) => "connected (cable plugged in)",
            Some((Carrier::Down, false, _)) => "link down (check the cable; restart after changing network ports)",
            Some((Carrier::Unknown, false, _)) => "link not confirmed",
        };
        let ip = self.live.and_then(|(_, _, ip)| ip);
        let linked = matches!(self.live, Some((Carrier::Up, false, _)));
        let pending = linked
            && self
                .acquiring_since
                .is_some_and(|since| now.saturating_sub(since) < ACQUIRING_REPORT_MS)
            && ip.is_none_or(|ip| ip.address == [0; 4]);
        // A refused offer is a definite answer; it ends the pending wording.
        let refused = self
            .refusal
            .filter(|_| linked && ip.is_none_or(|ip| ip.address == [0; 4]));
        let pending = pending && refused.is_none();
        let address = match ip {
            _ if pending => "Getting an address from DHCP.".into(),
            _ if refused.is_some() => format!(
                "DHCP offered an address this system cannot use yet ({}).",
                refused.unwrap_or_default()
            ),
            Some(ip) if ip.address != [0; 4] => {
                format!(
                    "Address {}/{}.",
                    std::net::Ipv4Addr::from(ip.address),
                    ip.prefix
                )
            }
            _ if linked && self.dhcp.is_some() => match self.dhcp {
                Some(Dhcp::Acquiring) => {
                    "No IPv4 address. Still waiting for DHCP to provide a usable address."
                }
                Some(Dhcp::Nak) => "The DHCP server refused the address. Retrying.",
                Some(Dhcp::Conflict) => {
                    "Address conflict: another device is using the address. Retrying."
                }
                Some(Dhcp::Expired) => "The DHCP lease expired. Retrying.",
                Some(Dhcp::TooShort(_)) => "The DHCP lease was too short to use. Retrying.",
                Some(Dhcp::LinkDown) => "DHCP is waiting for the network link.",
                _ => "IPv4 address not confirmed.",
            }
            .into(),
            None if self.live.is_some() => "IPv4 address not confirmed.".into(),
            _ => "No IPv4 address.".into(),
        };
        let router = if pending {
            "Router answered: not yet checked."
        } else {
            router_sentence(ip, self.probe.answer(now))
        };
        let settings = if owner.error.is_none() && !owner.runtime_available {
            match owner.phase {
                Phase::Stable
                    if owner.state.is_some_and(|state| state.pending == 0)
                        && owner.good != owner.active =>
                {
                    " New settings take effect after restart."
                }
                Phase::NextBoot if owner.state.is_some_and(|state| state.pending != 0) => {
                    " Saved settings are awaiting confirmation."
                }
                _ => "",
            }
        } else {
            ""
        };
        if self.live.is_none() {
            return format!("Network: {link}. {address}{settings}\n");
        }
        format!("Network: {link}. {address} {router}{settings}\n")
    }
}

pub fn refusal_reason(refusal: absd_net::dhcp::managed::Refusal) -> &'static str {
    use absd_net::dhcp::managed::Refusal;
    match refusal {
        Refusal::InvalidRouter => "its router address is unusable",
        Refusal::OnLinkSubnet => "it asks for a direct route to a whole network",
        Refusal::InvalidConfig => "the network stack rejected the address configuration",
        Refusal::BadRoutes => "its route list is invalid",
        Refusal::TooManyRoutes => "it needs more routes than the system can install",
        Refusal::RouterIsOurAddress => "its router has the same address as the one offered",
        Refusal::Other => "the offer failed a safety check",
    }
}

fn router_sentence(ip: Option<Ipv4State>, answer: Answer) -> &'static str {
    if ip.is_some_and(|ip| ip.address != [0; 4] && ip.gateway.is_none()) {
        return "No router configured.";
    }
    match answer {
        Answer::Yes => "Router answered: yes.",
        Answer::No => "Router answered: no.",
        Answer::NotConfirmed => "Router answered: not confirmed.",
    }
}

#[cfg(test)]
#[path = "network-tests.rs"]
mod tests;
