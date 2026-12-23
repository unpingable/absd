//! The operator's network access policy (`/etc/net-access.conf` in a
//! served boot): pure data, evaluated by the issuer, holding no authority.
//!
//! ```text
//! absd-net-access/1
//! resolver 10.0.2.3                   (or IP:PORT; 53 when absent)
//! resolver dhcp                       instead: the resolver of the DHCP lease in force
//! allow example.org 80 443            any context
//! allow mirror.lan 80 in 10.1.0.0/16  answers must lie in the range (and may be private there)
//! allow 192.168.1.10 8080 for local   a literal; only for local-console contexts
//! allow any 80 443 for remote         every name, public answers only
//! connections 2                       concurrent grants per scope
//! opens 16                            OPENs per scope, in total
//! bytes 1048576                       bytes per scope, in total, all grants
//! lifetime-ms 30000                   per grant (engine ceiling 60 s)
//! scope-ms 120000                     per scope, from the command's start
//! lookups 8                           RESOLVEs per scope
//! principal-opens 256                 OPENs per principal (session), all commands
//! principal-bytes 67108864            bytes per principal, all commands
//! principal-lookups 128               RESOLVEs per principal, all commands
//! lookup-rate 30                      RESOLVEs per principal per minute
//! private-answers no                  yes: private/special answers allowed for every name
//! ```
//!
//! local-lan yes allows local numeric RFC1918 destinations without exact rules.
//! Otherwise exact names and IPv4 literals only, no suffix or port range. The one
//! wildcard is the word `any` in place of a name: every syntactically valid
//! name, never a literal address, and never with `in`, so its answers pass
//! the public-answers filter like any other name's. A rule that names a host
//! replaces `any` for that host in the contexts the rule serves. A host
//! called `any` cannot be named.
//! Literal rules may name private or LAN addresses (owner ruling 1). Any
//! unknown, duplicate, numeric-looking or out-of-range line refuses the
//! whole file, which then denies everything.
//!
//! No policy at all denies everything. The interactive default
//! ([`interactive_default`]) is an ordinary policy text: the configuration
//! owner stores it as the `net-access` component of a machine whose image
//! brought no file, where `config show net-access` prints it and
//! `config apply` replaces it.
use super::{Address, Refusal};
use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_NAME: usize = super::MAX_NAME;
pub const MAX_CONNECTIONS: usize = 4;
pub const MAX_OPENS: u32 = 64;
pub const MAX_BYTES: u64 = 64 << 20;
pub const MAX_LIFETIME_MS: u64 = 60_000;
pub const MAX_SCOPE_MS: u64 = 600_000;
pub const MAX_LOOKUPS: u32 = 32;
pub const MAX_PRINCIPAL_OPENS: u32 = 4096;
pub const MAX_PRINCIPAL_BYTES: u64 = 1 << 30;
pub const MAX_PRINCIPAL_LOOKUPS: u32 = 1024;
pub const MAX_LOOKUP_RATE: u32 = 600;
pub const MAX_RULES: usize = 32;
pub const MAX_PORTS: usize = 8;
pub const MAX_POLICY_BYTES: usize = 4096;
pub const POLICY_HEADER: &str = "absd-net-access/1";
/// The word that stands for every name in an `allow` rule.
pub const ANY: &str = "any";
/// The resolver of QEMU's user network, which the built-in network
/// configuration (10.0.2.15 via 10.0.2.2) describes.
pub const QEMU_USER_RESOLVER: [u8; 4] = [10, 0, 2, 3];

/// The interactive default: an operator's remote and local sessions may
/// open ports 80 and 443 of any public name (outbound only; port 80 is
/// plain HTTP, which `fetch` labels unauthenticated). Service and boot contexts are not
/// named, so they get nothing from it. `resolver` is written when the
/// machine's network names one; without it every RESOLVE is refused
/// `NoResolver` until the operator applies a policy that has one.
pub fn interactive_default(resolver: Option<[u8; 4]>) -> String {
    let resolver = resolver.map_or(String::new(), |ip| alloc::format!("resolver {}.{}.{}.{}\n", ip[0], ip[1], ip[2], ip[3]));
    alloc::format!("{POLICY_HEADER}\n{resolver}allow any 80 443 for remote\nallow any 80 443 for local\nbytes 67108864\n")
}

/// The interactive default of a machine whose address comes from DHCP. It
/// names no address: `resolver dhcp` is resolved against the lease in force
/// each time a command starts ([`Policy::bind_lease`]), so this stored text
/// never has to change when a lease is acquired, renewed or lost, and an
/// ordinary `config apply` of it cannot fall out of step with the network.
pub fn interactive_default_dhcp() -> String {
    alloc::format!("{POLICY_HEADER}\nresolver {LEASE_RESOLVER}\nallow any 80 443 for remote\nallow any 80 443 for local\nbytes 67108864\n")
}

/// The word in place of a resolver address that means the lease's.
pub const LEASE_RESOLVER: &str = "dhcp";

/// Whether `bytes` is exactly the interactive default, with any resolver
/// line or none.
pub fn is_interactive_default(bytes: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(bytes) else { return false };
    if text == interactive_default(None) || text == interactive_default_dhcp() {
        return true;
    }
    let mut lines = text.split('\n');
    let resolver = lines.nth(1).and_then(|line| line.strip_prefix("resolver ")).and_then(parse_ipv4);
    resolver.is_some_and(|ip| text == interactive_default(Some(ip)))
}

/// Where an execution principal's authority comes from. The same policy
/// engine serves every context; a rule may be limited to one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    /// A program started in an authenticated remote (SSH) session.
    Remote,
    /// A program started from the authenticated local console.
    Local,
    /// Reserved: a boot-managed service (#186). No issuer admits it yet.
    Service,
    /// Reserved: a boot component (#224). No issuer admits it yet.
    Boot,
}

/// Lowercase, no trailing dot, labels of `[a-z0-9_-]` (1..=63) that do not
/// begin or end with `-`, at most [`MAX_NAME`] bytes, and not
/// numeric-looking (an all-digit last label or a `0x` label could be read
/// as an address by some other tool). `None` otherwise.
pub fn normalize_name(text: &str) -> Option<String> {
    let text = text.strip_suffix('.').unwrap_or(text);
    if text.is_empty() || text.len() > MAX_NAME {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    let good = labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && !label.starts_with("0x")
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    let numeric_tail = labels.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    (good && !numeric_tail).then_some(lower)
}

/// Strict dotted-quad, no leading zeros.
pub fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = text.split('.');
    for byte in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || (part.len() > 1 && part.starts_with('0')) || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *byte = part.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn within(ip: [u8; 4], net: [u8; 4], prefix: u8) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
    u32::from_be_bytes(ip) & mask == u32::from_be_bytes(net) & mask
}

/// Never a destination, whoever names it: this-network, loopback,
/// link-local, multicast, reserved and limited broadcast.
pub fn never(ip: [u8; 4]) -> bool {
    ip[0] == 0 || ip[0] == 127 || ip[0] >= 224 || within(ip, [169, 254, 0, 0], 16)
}

/// Not a public destination (IANA special-purpose registry, RFC 6890 and
/// successors): RFC 1918, shared space, IETF protocol assignments,
/// documentation, benchmarking and the 6to4 relay. Refused as a DNS answer
/// unless the rule's `in` range names it or the policy says
/// `private-answers yes`; a literal rule may still name one.
pub fn restricted(ip: [u8; 4]) -> bool {
    const BLOCKS: [([u8; 4], u8); 10] = [
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 2, 0], 24),
        ([192, 88, 99, 0], 24),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
    ];
    BLOCKS.iter().any(|&(net, prefix)| within(ip, net, prefix))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Target {
    Name(String),
    Address([u8; 4]),
    /// `any`: a rule's target only, never a request's.
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Rule {
    pub(super) target: Target,
    ports: Vec<u16>,
    /// `in NET/PREFIX`: the answers a name may bind to.
    range: Option<([u8; 4], u8)>,
    /// `for remote|local`: the only context the rule serves.
    context: Option<Context>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    installed: bool,
    resolver: Option<Address>,
    /// `resolver dhcp`: `resolver` is filled from the lease by `bind_lease`.
    resolver_from_lease: bool,
    rules: Vec<Rule>,
    pub connections: usize,
    pub opens: u32,
    pub bytes: u64,
    pub lifetime_ms: u64,
    pub scope_ms: u64,
    pub lookups: u32,
    pub principal_opens: u32,
    pub principal_bytes: u64,
    pub principal_lookups: u32,
    pub lookup_rate: u32,
    pub private_answers: bool,
    local_lan: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyError {
    /// 1-based line, 0 for the file as a whole.
    pub line: usize,
}

impl Policy {
    /// What an absent or invalid file means.
    pub fn deny_all() -> Self {
        Self {
            installed: false,
            resolver: None,
            resolver_from_lease: false,
            rules: Vec::new(),
            connections: 2,
            opens: 16,
            bytes: 1 << 20,
            lifetime_ms: 30_000,
            scope_ms: 120_000,
            lookups: 8,
            principal_opens: 256,
            principal_bytes: 64 << 20,
            principal_lookups: 128,
            lookup_rate: 30,
            private_answers: false,
            local_lan: false,
        }
    }

    pub fn installed(&self) -> bool {
        self.installed
    }

    pub fn resolver(&self) -> Option<Address> {
        self.resolver
    }

    /// The policy says `resolver dhcp`.
    pub fn resolver_from_lease(&self) -> bool {
        self.resolver_from_lease
    }

    /// This policy for the network as it is now. A policy that says
    /// `resolver dhcp` gets the resolver of the lease in force (`lease`), or
    /// none while there is no lease or the lease names none (lookups are
    /// then refused `NoResolver`). Any other policy is returned unchanged.
    /// The caller passes the engine's binding at the moment of use and
    /// keeps the result only for the command it starts; grants made under an
    /// earlier binding are retired by the binding's generation.
    pub fn bind_lease(mut self, lease: Option<[u8; 4]>) -> Self {
        if self.resolver_from_lease {
            self.resolver = lease.filter(|ip| !never(*ip)).map(|ip| Address { ip, port: 53 });
        }
        self
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, PolicyError> {
        let whole = PolicyError { line: 0 };
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(whole);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| whole)?;
        let mut policy = Self::deny_all();
        policy.installed = true;
        let mut seen: Vec<&str> = Vec::new();
        let mut lines = text.split('\n').enumerate();
        match lines.next() {
            Some((_, first)) if first == POLICY_HEADER => {}
            _ => return Err(PolicyError { line: 1 }),
        }
        for (index, line) in lines {
            let error = PolicyError { line: index + 1 };
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.bytes().any(|b| b != b' ' && !b.is_ascii_graphic()) {
                return Err(error);
            }
            let words: Vec<&str> = line.split(' ').collect();
            if words.iter().any(|w| w.is_empty()) {
                return Err(error);
            }
            let number = |text: &str, low: u64, high: u64| -> Result<u64, PolicyError> {
                if text.is_empty() || (text.len() > 1 && text.starts_with('0')) || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(error);
                }
                text.parse::<u64>().ok().filter(|n| (low..=high).contains(n)).ok_or(error)
            };
            if words[0] != "allow" {
                if words.len() != 2 || seen.contains(&words[0]) {
                    return Err(error);
                }
                seen.push(words[0]);
            }
            match words[0] {
                "allow" => policy.rules.push(Self::rule(&words[1..], &policy.rules, number, error)?),
                "resolver" if words[1] == LEASE_RESOLVER => policy.resolver_from_lease = true,
                "resolver" => {
                    let (ip, port) = match words[1].split_once(':') {
                        Some((ip, port)) => (ip, number(port, 1, 65535)? as u16),
                        None => (words[1], 53),
                    };
                    let ip = parse_ipv4(ip).filter(|ip| !never(*ip)).ok_or(error)?;
                    policy.resolver = Some(Address { ip, port });
                }
                "connections" => policy.connections = number(words[1], 1, MAX_CONNECTIONS as u64)? as usize,
                "opens" => policy.opens = number(words[1], 1, MAX_OPENS as u64)? as u32,
                "bytes" => policy.bytes = number(words[1], 1, MAX_BYTES)?,
                "lifetime-ms" => policy.lifetime_ms = number(words[1], 1000, MAX_LIFETIME_MS)?,
                "scope-ms" => policy.scope_ms = number(words[1], 1000, MAX_SCOPE_MS)?,
                "lookups" => policy.lookups = number(words[1], 1, MAX_LOOKUPS as u64)? as u32,
                "principal-opens" => policy.principal_opens = number(words[1], 1, MAX_PRINCIPAL_OPENS as u64)? as u32,
                "principal-bytes" => policy.principal_bytes = number(words[1], 1, MAX_PRINCIPAL_BYTES)?,
                "principal-lookups" => policy.principal_lookups = number(words[1], 1, MAX_PRINCIPAL_LOOKUPS as u64)? as u32,
                "lookup-rate" => policy.lookup_rate = number(words[1], 1, MAX_LOOKUP_RATE as u64)? as u32,
                "local-lan" if words[1] == "yes" => policy.local_lan = true,
                "private-answers" => {
                    policy.private_answers = match words[1] {
                        "yes" => true,
                        "no" => false,
                        _ => return Err(error),
                    }
                }
                _ => return Err(error),
            }
        }
        Ok(policy)
    }

    fn rule(
        words: &[&str],
        rules: &[Rule],
        number: impl Fn(&str, u64, u64) -> Result<u64, PolicyError>,
        error: PolicyError,
    ) -> Result<Rule, PolicyError> {
        if rules.len() == MAX_RULES || words.is_empty() {
            return Err(error);
        }
        let target = match parse_ipv4(words[0]) {
            Some(ip) if never(ip) => return Err(error),
            Some(ip) => Target::Address(ip),
            None if words[0] == ANY => Target::Any,
            None => match normalize_name(words[0]) {
                Some(name) if name == words[0] => Target::Name(name),
                _ => return Err(error),
            },
        };
        let mut ports = Vec::new();
        let mut rest = &words[1..];
        while let Some(word) = rest.first().filter(|w| w.bytes().all(|b| b.is_ascii_digit())) {
            let port = number(word, 1, 65535)? as u16;
            if ports.contains(&port) || ports.len() == MAX_PORTS {
                return Err(error);
            }
            ports.push(port);
            rest = &rest[1..];
        }
        if ports.is_empty() {
            return Err(error);
        }
        let mut range = None;
        let mut context = None;
        while let [keyword, value, tail @ ..] = rest {
            match *keyword {
                "in" if range.is_none() && matches!(target, Target::Name(_)) => {
                    let (net, prefix) = value.split_once('/').ok_or(error)?;
                    let net = parse_ipv4(net).ok_or(error)?;
                    let prefix = number(prefix, 8, 32)? as u8;
                    if never(net) || !within(net, net, prefix) || net != mask(net, prefix) {
                        return Err(error);
                    }
                    range = Some((net, prefix));
                }
                "for" if context.is_none() => {
                    context = Some(match *value {
                        "remote" => Context::Remote,
                        "local" => Context::Local,
                        _ => return Err(error),
                    })
                }
                _ => return Err(error),
            }
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(error);
        }
        if rules.iter().any(|r| r.target == target && (r.context.is_none() || context.is_none() || r.context == context)) {
            return Err(error);
        }
        Ok(Rule { target, ports, range, context })
    }

    /// The rule that decides `target` in `context`: the one naming it, else,
    /// for a name only, the `any` rule. A literal address is never `any`.
    fn rule_for(&self, target: &Target, context: Context) -> Option<&Rule> {
        let serving = |wanted: &Target| {
            self.rules
                .iter()
                .find(|r| &r.target == wanted && r.context.is_none_or(|c| c == context))
        };
        match target {
            Target::Name(_) => serving(target).or_else(|| serving(&Target::Any)),
            Target::Address(_) => serving(target),
            Target::Any => None,
        }
    }

    /// Whether a name may be resolved in this context at all.
    pub fn check_name(&self, name: &str, context: Context) -> Result<(), Refusal> {
        if !self.installed {
            return Err(Refusal::NoPolicy);
        }
        self.rule_for(&Target::Name(name.into()), context)
            .map(|_| ())
            .ok_or(Refusal::HostDenied)
    }

    /// Whether `port` of `name` is allowed in this context (the rule's
    /// ports; answers are filtered separately when one arrives).
    pub fn allows_port(&self, name: &str, port: u16, context: Context) -> bool {
        self.check_port(Target::Name(name.into()), port, context).is_ok()
    }

    /// Same numeric destination decision as a broker open, without issuing a grant.
    pub fn allows_literal(&self, ip: [u8; 4], port: u16, context: Context) -> bool {
        !never(ip) && port != 0 && self.check_port(Target::Address(ip), port, context).is_ok()
    }

    pub(super) fn local_echo(&self, ip: [u8; 4], context: Context) -> bool {
        self.installed && self.local_lan && context == Context::Local
            && matches!(ip, [10, ..] | [172, 16..=31, ..] | [192, 168, ..])
            && !self.rules.iter().any(|r| r.target == Target::Address(ip))
    }

    /// Whether a connection to `port` of this target is allowed.
    pub(super) fn check_port(&self, target: Target, port: u16, context: Context) -> Result<(), Refusal> {
        if !self.installed {
            return Err(Refusal::NoPolicy);
        }
        // An explicit address rule reserves that address even when it
        // belongs to another context. Never widen its port or context list.
        if self.local_lan && context == Context::Local && port != 0
            && matches!(target, Target::Address([10, ..] | [172, 16..=31, ..] | [192, 168, ..]))
            && !self.rules.iter().any(|r| r.target == target)
        {
            return Ok(());
        }
        let rule = self.rule_for(&target, context).ok_or(Refusal::HostDenied)?;
        rule.ports.contains(&port).then_some(()).ok_or(Refusal::PortDenied)
    }

    /// Whether `ip`, answered for `name`, may be bound. `local` is the
    /// issuer's own on-link network, treated like a private block.
    pub fn admissible_answer(&self, name: &str, ip: [u8; 4], context: Context, local: Option<([u8; 4], u8)>) -> bool {
        let Some(rule) = self.rule_for(&Target::Name(name.into()), context) else {
            return false;
        };
        if never(ip) {
            return false;
        }
        if let Some((net, prefix)) = rule.range {
            return within(ip, net, prefix);
        }
        let nonpublic = restricted(ip) || local.is_some_and(|(net, prefix)| within(ip, net, prefix));
        !nonpublic || self.private_answers
    }
}

fn mask(ip: [u8; 4], prefix: u8) -> [u8; 4] {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
    (u32::from_be_bytes(ip) & mask).to_be_bytes()
}
