//! Single-use HTTPS fixture state machine, over an owned native stream.
use crate::{
    http::ResponseParser,
    time::FixtureTime,
    transport::{IoEvent, Metrics, NativeTransport},
};
use absd_net::{datagram::channel::Pipe, stream};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore,
    client::Resumption,
    pki_types::{CertificateDer, ServerName},
    time_provider::TimeProvider,
    version::TLS13,
};
use std::{
    io::{self, BufWriter, Read, Write},
    sync::Arc,
};

#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub unix_seconds: Option<u64>,
    pub child_start_ms: u64,
    pub grant_expiry_ms: u64,
    pub expected_body_len: usize,
}
pub struct DocumentSettings<'a> {
    pub peer: absd_net::datagram::Address,
    pub name: &'a str,
    pub path: &'a str,
    pub issuer_spki: [u8; 32],
    /// `Some`: validate the presented chain against this store, and ignore
    /// the issuer and its pin. `None`: the pinned direct issuer.
    pub roots: Option<Arc<RootCertStore>>,
    pub time: Arc<crate::app_policy::AppTime>,
}

pub(crate) fn document_request(document: &DocumentSettings<'_>) -> Result<Vec<u8>, Outcome> {
    if document.peer.port == 0
        || document.peer.ip[0] == 0
        || document.peer.ip[0] >= 224
        || document.name.len() > 253
        || document.path.len() > 1024
        || !document.path.starts_with('/')
        || !document
            .name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
        || !document
            .path
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
    {
        return Err(Outcome::Config);
    }
    rustls::pki_types::DnsName::try_from(document.name).map_err(|_| Outcome::Config)?;
    Ok(format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        document.path, document.name, document.peer.port
    )
    .into_bytes())
}

fn verify_document(
    tls: &ClientConnection,
    issuer: &[u8],
    document: &DocumentSettings<'_>,
    remaining_fetch_ms: u64,
) -> Result<(u64, u64), Outcome> {
    let bounds = document.time.bounds().ok_or(Outcome::Time)?;
    let (leaf, intermediates) = tls
        .peer_certificates()
        .and_then(|chain| chain.split_first())
        .ok_or(Outcome::Certificate)?;
    let horizon = remaining_fetch_ms
        .checked_add(crate::app_policy::COVERAGE_CLOCK_MARGIN_MS)
        .ok_or(Outcome::Time)?
        .max(15_000);
    let upper = bounds.1.checked_add(horizon).ok_or(Outcome::Time)?;
    // One immutable direct leaf has one contiguous validity interval. Validate
    // a larger coverage window once; actual clock uncertainty stays <=5 seconds.
    // Near-expiry leaves may be conservatively refused before sending HTTP.
    if let Some(roots) = &document.roots {
        // The same for a chain to the root store: one path, valid at both ends.
        crate::app_policy::verify_chain(
            roots,
            leaf.as_ref(),
            intermediates,
            document.name,
            (bounds.0, upper),
        )
        .map_err(|_| Outcome::Certificate)?;
    } else {
        for point in [bounds.0, upper] {
            crate::app_policy::verify_direct(
                issuer,
                &document.issuer_spki,
                leaf.as_ref(),
                document.name,
                (point, point),
            )
            .map_err(|_| Outcome::Certificate)?;
        }
    }
    let coverage = (
        bounds.0 / 1000 * 1000,
        upper.checked_add(999).ok_or(Outcome::Time)? / 1000 * 1000,
    );
    within_coverage(document, coverage)?;
    Ok(coverage)
}

pub(crate) fn within_coverage(
    document: &DocumentSettings<'_>,
    coverage: (u64, u64),
) -> Result<(u64, u64), Outcome> {
    let bounds = document.time.bounds().ok_or(Outcome::Time)?;
    if bounds.0 < coverage.0 || bounds.1 > coverage.1 {
        return Err(Outcome::Time);
    }
    Ok(bounds)
}
#[derive(Clone, Copy, Debug)]
pub struct Hooks {
    pub now_ms: fn() -> u64,
    pub pause_ms: fn(u64),
    pub cancelled: fn() -> bool,
    pub io_event: fn(IoEvent),
    pub phase_event: fn(Phase),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Init,
    Handshake,
    Request,
    Headers,
    Body,
    Closing,
    ErrorClosing,
    Closed,
    Fenced,
}
impl Phase {
    pub fn code(self) -> &'static str {
        match self {
            Self::Init => "INIT",
            Self::Handshake => "HANDSHAKE",
            Self::Request => "REQUEST",
            Self::Headers => "HEADERS",
            Self::Body => "BODY",
            Self::Closing => "CLOSING",
            Self::ErrorClosing => "ERROR_CLOSING",
            Self::Closed => "CLOSED",
            Self::Fenced => "FENCED",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Config,
    Time,
    Cancelled,
    Timeout,
    Clock,
    Native,
    Tls,
    Certificate,
    Http,
    HttpIncomplete,
    Output,
    Truncated,
    WireBudget,
    CloseIncomplete,
}
impl Outcome {
    pub fn code(self) -> &'static str {
        match self {
            Self::Success => "SUCCESS",
            Self::Config => "CONFIG",
            Self::Time => "TIME",
            Self::Cancelled => "CANCELLED",
            Self::Timeout => "TIMEOUT",
            Self::Clock => "CLOCK",
            Self::Native => "NATIVE",
            Self::Tls => "TLS",
            Self::Certificate => "CERTIFICATE",
            Self::Http => "HTTP",
            Self::HttpIncomplete => "HTTP_INCOMPLETE",
            Self::Output => "OUTPUT",
            Self::Truncated => "TRUNCATED",
            Self::WireBudget => "WIRE_BUDGET",
            Self::CloseIncomplete => "CLOSE_INCOMPLETE",
        }
    }
}
/// Terminal pre-authentication queued TLS output, never proof of peer receipt.
#[derive(Debug)]
pub struct ErrorOutput {
    pub queued: bool,
    pub attempts: usize,
    pub native_write_calls: u64,
    pub native_bytes_accepted: u64,
    pub queue_drained: bool,
    pub error: Option<Outcome>,
}

#[derive(Debug)]
pub struct Report {
    pub outcome: Outcome,
    pub phase: Phase,
    pub metrics: Metrics,
    pub http_emitted: usize,
    pub preauth_http_emitted: usize,
    pub http_body: usize,
    pub authenticated: bool,
    pub peer_closed: bool,
    pub local_close_drained: bool,
    pub native_close_accepted: bool,
    pub protocol_version: Option<String>,
    pub cipher: Option<String>,
    pub group: Option<String>,
    pub native_error: Option<stream::Error>,
    pub tls_error_code: Option<&'static str>,
    pub http_error_code: Option<&'static str>,
    pub cleanup_error: Option<Outcome>,
    /// Secondary best-effort output; `outcome` keeps the original TLS failure.
    pub error_output: Option<ErrorOutput>,
    /// Maximum measured init/process/document-verification/write/close wall-clock span.
    pub max_crypto_ms: u64,
    /// Application output is released only after the complete terminal checks.
    pub document: Option<Vec<u8>>,
    pub leaf_der: Option<Vec<u8>>,
    /// The certificates the peer presented after its leaf, in its order.
    pub intermediates_der: Vec<Vec<u8>>,
    pub verified_time: Option<(u64, u64)>,
}
impl Report {
    fn new() -> Self {
        Self {
            outcome: Outcome::Config,
            phase: Phase::Init,
            metrics: Metrics::default(),
            http_emitted: 0,
            preauth_http_emitted: 0,
            http_body: 0,
            authenticated: false,
            peer_closed: false,
            local_close_drained: false,
            native_close_accepted: false,
            protocol_version: None,
            cipher: None,
            group: None,
            native_error: None,
            tls_error_code: None,
            http_error_code: None,
            cleanup_error: None,
            error_output: None,
            max_crypto_ms: 0,
            document: None,
            leaf_der: None,
            intermediates_der: Vec::new(),
            verified_time: None,
        }
    }
}

// These decisions are used by the live pump and bounded transition tests.
#[derive(Clone, Copy, Debug)]
struct Gate {
    phase: Phase,
    authenticated: bool,
    incomplete: bool,
}
impl Gate {
    fn new() -> Self {
        Self {
            phase: Phase::Init,
            authenticated: false,
            incomplete: false,
        }
    }
    fn io_allowed(self) -> bool {
        !matches!(self.phase, Phase::Init | Phase::Closed | Phase::Fenced)
    }
    fn verified(&mut self, tls13: bool, alpn: bool) -> bool {
        if self.phase != Phase::Handshake || !tls13 || !alpn {
            self.phase = Phase::Fenced;
            return false;
        }
        self.authenticated = true;
        self.phase = Phase::Request;
        true
    }
    fn request_allowed(self) -> bool {
        self.phase == Phase::Request && self.authenticated
    }
    fn eof(&mut self) -> Outcome {
        let result = if matches!(self.phase, Phase::Closing | Phase::ErrorClosing) {
            Outcome::CloseIncomplete
        } else {
            Outcome::Truncated
        };
        self.fail(result)
    }
    fn fail(&mut self, error: Outcome) -> Outcome {
        self.phase = Phase::Fenced;
        if self.incomplete {
            Outcome::HttpIncomplete
        } else {
            error
        }
    }
    fn short_http(&mut self) {
        self.incomplete = true;
        self.phase = if self.authenticated {
            Phase::ErrorClosing
        } else {
            Phase::Fenced
        };
    }
    fn finish(&mut self, peer: bool, drained: bool, closed: bool) -> Outcome {
        if !self.authenticated
            || !peer
            || !drained
            || !closed
            || !matches!(self.phase, Phase::Closing | Phase::ErrorClosing)
        {
            return self.fail(Outcome::CloseIncomplete);
        }
        self.phase = Phase::Closed;
        if self.incomplete {
            Outcome::HttpIncomplete
        } else {
            Outcome::Success
        }
    }
}

// Maximum wall-clock span among these measured calls, not all crypto CPU or
// a preemption bound. A rewound sample refuses continuation.
fn observe_crypto_span(start: u64, hooks: Hooks, report: &mut Report) -> Result<(), Outcome> {
    let elapsed = (hooks.now_ms)().checked_sub(start).ok_or(Outcome::Clock)?;
    report.max_crypto_ms = report.max_crypto_ms.max(elapsed);
    Ok(())
}

fn classify(error: &rustls::Error) -> (Outcome, &'static str) {
    use rustls::{CertificateError as C, Error as E};
    match error {
        E::FailedToGetCurrentTime => (Outcome::Time, "TIME_UNAVAILABLE"),
        E::FailedToGetRandomBytes => (Outcome::Tls, "ENTROPY_UNAVAILABLE"),
        E::AlertReceived(rustls::AlertDescription::NoApplicationProtocol) => {
            (Outcome::Tls, "ALPN_UNAVAILABLE")
        }
        E::InvalidCertificate(e) => (
            Outcome::Certificate,
            match e {
                C::UnknownIssuer => "UNKNOWN_ISSUER",
                C::BadSignature => "BAD_SIGNATURE",
                C::Expired | C::ExpiredContext { .. } => "EXPIRED",
                C::NotValidYet | C::NotValidYetContext { .. } => "NOT_YET_VALID",
                C::NotValidForName | C::NotValidForNameContext { .. } => "WRONG_NAME",
                _ => "CERTIFICATE_INVALID",
            },
        ),
        _ => (Outcome::Tls, "TLS_PROTOCOL"),
    }
}

fn prepare(
    root: &[u8],
    settings: Settings,
    hooks: Hooks,
    report: &mut Report,
) -> Result<(ClientConnection, ResponseParser, u64), Outcome> {
    prepare_profile(root, settings, hooks, report, None, false)
}

fn transaction_deadline(
    settings: Settings,
    now: u64,
    application_fetch: bool,
) -> Result<u64, Outcome> {
    if now < settings.child_start_ms {
        return Err(Outcome::Clock);
    }
    let (timeout, max_grant) = if application_fetch {
        (crate::fetch::MAX_TIMEOUT_MS, crate::fetch::MAX_TIMEOUT_MS)
    } else {
        (10_000, 15_000)
    };
    let end = settings
        .child_start_ms
        .checked_add(timeout)
        .ok_or(Outcome::Config)?;
    let latest = settings
        .child_start_ms
        .checked_add(max_grant)
        .ok_or(Outcome::Config)?;
    if settings.grant_expiry_ms > latest {
        return Err(Outcome::Config);
    }
    let deadline = end.min(settings.grant_expiry_ms);
    if now >= deadline {
        return Err(Outcome::Timeout);
    }
    Ok(deadline)
}

fn prepare_profile(
    root: &[u8],
    settings: Settings,
    hooks: Hooks,
    report: &mut Report,
    document: Option<&DocumentSettings<'_>>,
    application_fetch: bool,
) -> Result<(ClientConnection, ResponseParser, u64), Outcome> {
    let deadline = transaction_deadline(settings, (hooks.now_ms)(), application_fetch)?;
    let store = document.and_then(|document| document.roots.clone());
    if store.as_ref().map_or(root.is_empty() || root.len() > 4096, |roots| {
        roots.is_empty() || !root.is_empty()
    }) {
        return Err(Outcome::Config);
    }
    let (parser, roots, time): (_, Arc<RootCertStore>, Arc<dyn TimeProvider>) = if let Some(
        document,
    ) = document
    {
        document_request(document)?;
        let roots = match store {
            Some(roots) => roots,
            None => Arc::new(
                crate::app_policy::pinned_roots(root, &document.issuer_spki)
                    .map_err(|_| Outcome::Config)?,
            ),
        };
        (ResponseParser::document(), roots, document.time.clone())
    } else {
        let parser =
            ResponseParser::new(settings.expected_body_len).map_err(|_| Outcome::Config)?;
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(root.to_vec()))
            .map_err(|_| Outcome::Config)?;
        let time = Arc::new(
            FixtureTime::new(
                settings.unix_seconds,
                settings.child_start_ms,
                settings.grant_expiry_ms,
                hooks.now_ms,
            )
            .ok_or(Outcome::Time)?,
        );
        (parser, Arc::new(roots), time)
    };
    time.current_time().ok_or(Outcome::Time)?;
    let mut config = ClientConfig::builder_with_details(
        Arc::new(rustls::crypto::ring::default_provider()),
        time,
    )
    .with_protocol_versions(&[&TLS13])
    .map_err(|_| Outcome::Config)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.max_fragment_size = Some(1024);
    config.cert_compressors.clear();
    config.cert_decompressors.clear();
    let start = (hooks.now_ms)();
    let initialized = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(document.map_or(crate::SERVER_NAME, |d| d.name))
            .map_err(|_| Outcome::Config)?
            .to_owned(),
    );
    observe_crypto_span(start, hooks, report)?;
    let mut tls = initialized.map_err(|e| {
        let (outcome, code) = classify(&e);
        report.tls_error_code = Some(code);
        outcome
    })?;
    tls.set_buffer_limit(Some(8192));
    Ok((tls, parser, deadline))
}

const ERROR_OUTPUT_ATTEMPTS: usize = 16;
const ERROR_OUTPUT_BYTES: u64 = 1024;

// The default Write::write_vectored submits only the first nonempty slice.
// Pinned rustls write_tls performs one such call per attempt. Clamp before
// submission, so even the first externally visible effect respects the cap.
struct ErrorWriter<'a, P: Pipe> {
    transport: &'a mut NativeTransport<P>,
    remaining: usize,
}
impl<P: Pipe> Write for ErrorWriter<'_, P> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self
            .transport
            .write(&bytes[..bytes.len().min(self.remaining)])?;
        self.remaining -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.transport.flush()
    }
}

fn drain_error_output<P: Pipe>(
    tls: &mut ClientConnection,
    transport: &mut NativeTransport<P>,
    hooks: Hooks,
) -> ErrorOutput {
    let start_calls = transport.metrics.write_calls;
    let start_bytes = transport.metrics.write_accepted;
    let mut output = ErrorOutput {
        queued: tls.wants_write(),
        attempts: 0,
        native_write_calls: 0,
        native_bytes_accepted: 0,
        queue_drained: false,
        error: None,
    };
    while tls.wants_write() {
        // check() retains the original deadline, cancellation and monotonic
        // samples. It never reconstructs a spent client or authority.
        if transport.check().is_err() {
            output.error = Some(transport.outcome.unwrap_or(Outcome::Native));
            break;
        }
        let accepted = transport.metrics.write_accepted - start_bytes;
        if output.attempts >= ERROR_OUTPUT_ATTEMPTS || accepted >= ERROR_OUTPUT_BYTES {
            output.error = Some(Outcome::WireBudget);
            break;
        }
        output.attempts += 1;
        let result = tls.write_tls(&mut ErrorWriter {
            transport,
            remaining: ERROR_OUTPUT_BYTES.saturating_sub(accepted) as usize,
        });
        // A successful or uncertain first effect cannot be recalled. Refuse
        // all later submissions if the I/O straddled a clock/cancel boundary.
        if transport.check().is_err() {
            output.error = Some(transport.outcome.unwrap_or(Outcome::Native));
            break;
        }
        match result {
            Ok(0) => {
                output.error = Some(Outcome::Native);
                break;
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => (hooks.pause_ms)(5),
            Err(_) => {
                output.error = Some(transport.outcome.unwrap_or(Outcome::Native));
                break;
            }
        }
    }
    output.native_write_calls = transport.metrics.write_calls - start_calls;
    output.native_bytes_accepted = transport.metrics.write_accepted - start_bytes;
    output.queue_drained = !tls.wants_write();
    transport.fence();
    output
}

pub fn run<P: Pipe>(pipe: P, root_der: &[u8], settings: Settings, hooks: Hooks) -> Report {
    run_with_ipv6_peer(pipe, root_der, settings, hooks, None, None)
}

/// Fetch one configured bounded document over an existing native stream grant.
pub fn run_document<P: Pipe>(
    pipe: P,
    issuer_der: &[u8],
    settings: Settings,
    hooks: Hooks,
    document: &DocumentSettings<'_>,
) -> Report {
    run_with_ipv6_peer(pipe, issuer_der, settings, hooks, None, Some(document))
}

/// Run the same bounded fixture over an explicitly selected IPv6 stream grant.
/// TLS SNI, HTTP Host, trust, time and budgets retain the existing fixture policy.
/// An IPv6 address neither grants an endpoint nor enables routing or fallback.
pub fn run_ipv6<P: Pipe>(
    pipe: P,
    peer: absd_net::ipv6::Address,
    root_der: &[u8],
    settings: Settings,
    hooks: Hooks,
) -> Report {
    run_with_ipv6_peer(pipe, root_der, settings, hooks, Some(peer), None)
}

fn run_with_ipv6_peer<P: Pipe>(
    pipe: P,
    root_der: &[u8],
    settings: Settings,
    hooks: Hooks,
    peer: Option<absd_net::ipv6::Address>,
    document: Option<&DocumentSettings<'_>>,
) -> Report {
    run_over(
        root_der,
        settings,
        hooks,
        document,
        None,
        |deadline| match peer {
            Some(peer) => NativeTransport::new_ipv6(pipe, peer, deadline, hooks),
            None => match document {
                Some(d) => NativeTransport::new_peer(pipe, d.peer, deadline, hooks),
                None => NativeTransport::new(pipe, deadline, hooks),
            },
        },
    )
}

const FETCH_OUTPUT_BUFFER_BYTES: usize = 8 * 1024;

pub(crate) fn run_application<P: Pipe>(
    client: absd_net::appnet::Client<P>,
    connection: absd_net::appnet::Connection,
    issuer: &[u8],
    settings: Settings,
    hooks: Hooks,
    document: &DocumentSettings<'_>,
    body_limit: usize,
    location: bool,
    sink: &mut dyn Write,
) -> Report {
    let mut buffered = BufWriter::with_capacity(FETCH_OUTPUT_BUFFER_BYTES, sink);
    let report = run_over(
        issuer,
        settings,
        hooks,
        Some(document),
        Some((body_limit, location, &mut buffered)),
        |deadline| {
            NativeTransport::new_application(
                client,
                connection,
                body_limit as u64 + crate::transport::RX_LIMIT,
                deadline,
                hooks,
            )
        },
    );
    // A failed fetch must not flush an incomplete final batch while dropping.
    let _ = buffered.into_parts();
    report
}

fn run_over<P: Pipe>(
    root_der: &[u8],
    settings: Settings,
    hooks: Hooks,
    document: Option<&DocumentSettings<'_>>,
    mut streaming: Option<(usize, bool, &mut dyn Write)>,
    transport: impl FnOnce(u64) -> NativeTransport<P>,
) -> Report {
    let mut report = Report::new();
    (hooks.phase_event)(Phase::Init);
    let prepared = match document {
        Some(d) => prepare_profile(
            root_der,
            settings,
            hooks,
            &mut report,
            Some(d),
            streaming.is_some(),
        ),
        None => prepare(root_der, settings, hooks, &mut report),
    };
    let (mut tls, mut parser, deadline) = match prepared {
        Ok(value) => value,
        Err(error) => {
            drop(transport);
            report.outcome = error;
            report.phase = Phase::Fenced;
            report.metrics.pipe_fenced = true;
            (hooks.phase_event)(Phase::Fenced);
            return report;
        }
    };
    if let Some((limit, location, _)) = streaming.as_ref() {
        parser = if *location {
            ResponseParser::location()
        } else {
            ResponseParser::streaming(*limit)
        };
    }
    let mut transport = transport(deadline);
    let mut gate = Gate::new();
    gate.phase = Phase::Handshake;
    (hooks.phase_event)(gate.phase);
    let mut last_phase = gate.phase;
    let mut request_at = 0;
    let document_request = document.map(|d| document_request(d).expect("validated request"));
    let request = document_request.as_deref().unwrap_or(b"GET /native-network HTTP/1.1\r\nHost: absd-fixture.test:4443\r\nConnection: close\r\n\r\n");
    let mut sent_close = false;
    let mut verified_coverage = None;
    if transport.connect().is_err() {
        report.outcome = gate.fail(transport.outcome.unwrap_or(Outcome::Native));
    } else {
        'pump: while gate.io_allowed() {
            if let Some(document) = document {
                let checked = if let Some(coverage) = verified_coverage {
                    within_coverage(document, coverage)
                } else {
                    document.time.bounds().ok_or(Outcome::Time)
                };
                if let Err(cause) = checked {
                    report.outcome = gate.fail(cause);
                    break;
                }
            }
            if transport.check().is_err() {
                let cause = transport.outcome.unwrap_or(Outcome::Native);
                if gate.incomplete {
                    report.cleanup_error = Some(cause);
                }
                report.outcome = gate.fail(cause);
                break;
            }
            let mut progress = false;
            if gate.request_allowed() && !tls.wants_write() {
                let before = (hooks.now_ms)();
                let wrote = tls.writer().write(&request[request_at..]);
                // Accepted plaintext remains counted even if the following clock
                // observation refuses continuation. No ciphertext is replayed.
                if let Ok(n) = &wrote {
                    if !gate.authenticated {
                        report.preauth_http_emitted += *n;
                    }
                    report.http_emitted += *n;
                    request_at += *n;
                }
                if let Err(cause) = observe_crypto_span(before, hooks, &mut report) {
                    report.outcome = gate.fail(cause);
                    break;
                }
                match wrote {
                    Ok(0) => {
                        report.outcome = gate.fail(Outcome::Tls);
                        break;
                    }
                    Ok(_) => {
                        progress = true;
                        if request_at == request.len() {
                            gate.phase = Phase::Headers;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        report.outcome = gate.fail(Outcome::Tls);
                        break;
                    }
                }
            }
            if gate.phase != last_phase && (gate.phase != Phase::Headers || !tls.wants_write()) {
                (hooks.phase_event)(gate.phase);
                last_phase = gate.phase;
            }
            if tls.wants_write() {
                match tls.write_tls(&mut transport) {
                    Ok(n) => progress |= n > 0,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        let cause = transport.outcome.unwrap_or(Outcome::Native);
                        if gate.incomplete {
                            report.cleanup_error = Some(cause);
                        }
                        report.outcome = gate.fail(cause);
                        break;
                    }
                }
            }
            // The Headers marker proves all GET ciphertext was accepted, before response reads.
            if gate.phase == Phase::Headers && last_phase != Phase::Headers && !tls.wants_write() {
                (hooks.phase_event)(gate.phase);
                last_phase = gate.phase;
            }
            if tls.wants_read() {
                match tls.read_tls(&mut transport) {
                    Ok(0) => {
                        if transport.metrics.native_eof && !report.peer_closed {
                            if gate.incomplete {
                                report.cleanup_error = Some(Outcome::CloseIncomplete);
                            }
                            report.outcome = gate.eof();
                            break;
                        }
                    }
                    Ok(n) => {
                        progress |= n > 0;
                        let before = (hooks.now_ms)();
                        let processed = tls.process_new_packets();
                        if let Err(cause) = observe_crypto_span(before, hooks, &mut report) {
                            if gate.incomplete {
                                report.cleanup_error = Some(cause);
                            }
                            report.outcome = gate.fail(cause);
                            break;
                        }
                        match processed {
                            Ok(state) => report.peer_closed |= state.peer_has_closed(),
                            Err(e) => {
                                let (cause, code) = classify(&e);
                                report.tls_error_code = Some(code);
                                // The shared TLS queue may include earlier output.
                                // After HTTP generation it is not an alert-only
                                // queue: preserve immediate fencing in that case.
                                if gate.phase == Phase::Handshake && report.http_emitted == 0 {
                                    report.error_output =
                                        Some(drain_error_output(&mut tls, &mut transport, hooks));
                                }
                                report.outcome = gate.fail(cause);
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        let cause = transport.outcome.unwrap_or(Outcome::Native);
                        if gate.incomplete {
                            report.cleanup_error = Some(cause);
                        }
                        report.outcome = gate.fail(cause);
                        break;
                    }
                }
            }
            if gate.phase == Phase::Handshake && !tls.is_handshaking() {
                if let Some(document) = document {
                    let before = (hooks.now_ms)();
                    let remaining_fetch_ms = if streaming.is_some() {
                        deadline.saturating_sub(before)
                    } else {
                        0
                    };
                    let checked = verify_document(&tls, root_der, document, remaining_fetch_ms);
                    match observe_crypto_span(before, hooks, &mut report).and(checked) {
                        Ok(coverage) => verified_coverage = Some(coverage),
                        Err(cause) => {
                            if cause == Outcome::Certificate {
                                report.tls_error_code = Some(if document.roots.is_some() {
                                    "CHAIN_COVERAGE"
                                } else {
                                    "DIRECT_ISSUER_COVERAGE"
                                });
                            }
                            report.outcome = gate.fail(cause);
                            break;
                        }
                    }
                }
                let tls13 = tls.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
                let alpn = tls.alpn_protocol() == Some(b"http/1.1".as_slice());
                report.protocol_version =
                    tls.protocol_version().map(|version| format!("{version:?}"));
                if !gate.verified(tls13, alpn) {
                    report.outcome = Outcome::Tls;
                    report.tls_error_code = Some(if !tls13 {
                        "TLS_VERSION_UNSUPPORTED"
                    } else {
                        "ALPN_UNAVAILABLE"
                    });
                    break;
                }
                report.authenticated = true;
                report.cipher = tls
                    .negotiated_cipher_suite()
                    .map(|s| format!("{:?}", s.suite()));
                report.group = tls
                    .negotiated_key_exchange_group()
                    .map(|g| format!("{:?}", g.name()));
            }
            if gate.authenticated {
                let mut scratch = [0u8; 1024];
                loop {
                    match tls.reader().read(&mut scratch) {
                        Ok(0) => break,
                        Ok(n) => {
                            progress = true;
                            if gate.phase == Phase::Request {
                                report.outcome = gate.fail(Outcome::Http);
                                report.http_error_code = Some("UNSOLICITED_RESPONSE");
                                break 'pump;
                            }
                            let parsed = match &mut streaming {
                                Some((_, _, sink)) => parser.feed_to(&scratch[..n], *sink),
                                None => parser.feed(&scratch[..n]),
                            };
                            if let Err(e) = parsed {
                                report.http_error_code = Some(e.code());
                                report.outcome = gate.fail(if e == crate::http::Error::Output {
                                    Outcome::Output
                                } else {
                                    Outcome::Http
                                });
                                break 'pump;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                            report.outcome = gate.eof();
                            break 'pump;
                        }
                        Err(_) => {
                            report.outcome = gate.fail(Outcome::Tls);
                            break 'pump;
                        }
                    }
                }
                if matches!(gate.phase, Phase::Headers | Phase::Body) {
                    if parser.is_complete() {
                        gate.phase = Phase::Closing;
                    } else if parser.headers_complete() {
                        gate.phase = Phase::Body;
                    }
                }
                if report.peer_closed && !parser.is_complete() {
                    report.http_error_code = parser.finish().err().map(|e| e.code());
                    gate.short_http();
                }
            }
            if matches!(gate.phase, Phase::Closing | Phase::ErrorClosing) {
                if !sent_close {
                    let before = (hooks.now_ms)();
                    tls.send_close_notify();
                    sent_close = true;
                    if let Err(cause) = observe_crypto_span(before, hooks, &mut report) {
                        if gate.incomplete {
                            report.cleanup_error = Some(cause);
                        }
                        report.outcome = gate.fail(cause);
                        break;
                    }
                    progress = true;
                }
                report.local_close_drained = sent_close && !tls.wants_write();
                if report.peer_closed && report.local_close_drained {
                    let result = transport.close();
                    report.native_close_accepted = result.is_ok();
                    if result.is_err() && gate.incomplete {
                        report.cleanup_error = Some(transport.outcome.unwrap_or(Outcome::Native));
                    }
                    report.outcome = gate.finish(
                        report.peer_closed,
                        report.local_close_drained,
                        report.native_close_accepted,
                    );
                    break;
                }
            }
            if gate.phase != last_phase && (gate.phase != Phase::Headers || !tls.wants_write()) {
                (hooks.phase_event)(gate.phase);
                last_phase = gate.phase;
            }
            if !progress {
                (hooks.pause_ms)(5);
            }
        }
    }
    if report.outcome == Outcome::Success {
        if let Some(document) = document {
            let checked = transport
                .terminal_check()
                .and_then(|_| verified_coverage.ok_or(Outcome::Certificate))
                .and_then(|coverage| {
                    if let Some((_, _, sink)) = &mut streaming {
                        within_coverage(document, coverage)?;
                        sink.flush().map_err(|_| Outcome::Output)?;
                    }
                    within_coverage(document, coverage)
                })
                .and_then(|bounds| transport.terminal_check().map(|_| bounds));
            match checked {
                Ok(bounds) => {
                    report.document = parser.take_document();
                    let presented = tls.peer_certificates().and_then(|c| c.split_first());
                    report.leaf_der = presented.map(|(leaf, _)| leaf.as_ref().to_vec());
                    report.intermediates_der = presented
                        .map(|(_, rest)| rest.iter().map(|c| c.as_ref().to_vec()).collect())
                        .unwrap_or_default();
                    report.verified_time = Some(bounds);
                }
                Err(cause) => report.outcome = gate.fail(cause),
            }
        }
    }
    if gate.phase != Phase::Closed {
        transport.fence();
    }
    report.phase = gate.phase;
    report.metrics = transport.metrics;
    report.native_error = transport.native_error;
    report.http_body = parser.body_len();
    (hooks.phase_event)(report.phase);
    report
}

#[cfg(test)]
mod alert_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_fetch_deadline_uses_requested_budget_only_for_appnet() {
        let settings = Settings {
            unix_seconds: None,
            child_start_ms: 100,
            grant_expiry_ms: 45_100,
            expected_body_len: 0,
        };
        assert_eq!(transaction_deadline(settings, 11_101, true), Ok(45_100));
        assert_eq!(
            transaction_deadline(settings, 45_100, true),
            Err(Outcome::Timeout)
        );
        assert_eq!(
            transaction_deadline(settings, 99, true),
            Err(Outcome::Clock)
        );
        assert_eq!(
            transaction_deadline(settings, 100, false),
            Err(Outcome::Config)
        );
        let fixture = Settings {
            grant_expiry_ms: 15_100,
            ..settings
        };
        assert_eq!(transaction_deadline(fixture, 100, false), Ok(10_100));
        let oversized = Settings {
            grant_expiry_ms: 60_101,
            ..settings
        };
        assert_eq!(
            transaction_deadline(oversized, 100, true),
            Err(Outcome::Config)
        );
    }

    #[test]
    fn bounded_authentication_and_terminal_transition_cases() {
        for phase in [
            Phase::Init,
            Phase::Handshake,
            Phase::Request,
            Phase::Headers,
            Phase::Body,
            Phase::Closing,
            Phase::ErrorClosing,
            Phase::Closed,
            Phase::Fenced,
        ] {
            for tls13 in [false, true] {
                for alpn in [false, true] {
                    let mut g = Gate {
                        phase,
                        authenticated: false,
                        incomplete: false,
                    };
                    let accepted = g.verified(tls13, alpn);
                    assert_eq!(accepted, phase == Phase::Handshake && tls13 && alpn);
                    assert_eq!(g.request_allowed(), accepted);
                }
            }
        }
        for phase in [Phase::Closed, Phase::Fenced] {
            let g = Gate {
                phase,
                authenticated: true,
                incomplete: false,
            };
            assert!(!g.io_allowed());
            assert!(!g.request_allowed());
        }
    }
    #[test]
    fn uncertainty_and_eof_spend_the_state_without_timeout_or_replay() {
        for phase in [
            Phase::Handshake,
            Phase::Request,
            Phase::Headers,
            Phase::Body,
        ] {
            let mut g = Gate {
                phase,
                authenticated: true,
                incomplete: false,
            };
            assert_eq!(g.eof(), Outcome::Truncated);
            assert!(!g.io_allowed());
            assert!(!g.request_allowed());
            let mut g = Gate {
                phase,
                authenticated: true,
                incomplete: false,
            };
            assert_eq!(g.fail(Outcome::Native), Outcome::Native);
            assert_eq!(g.phase, Phase::Fenced);
            assert!(!g.io_allowed());
        }
    }
    #[test]
    fn incomplete_http_survives_every_cleanup_outcome() {
        for peer in [false, true] {
            for drained in [false, true] {
                for closed in [false, true] {
                    let mut g = Gate {
                        phase: Phase::Body,
                        authenticated: true,
                        incomplete: false,
                    };
                    g.short_http();
                    assert_eq!(g.phase, Phase::ErrorClosing);
                    assert_eq!(g.finish(peer, drained, closed), Outcome::HttpIncomplete);
                    assert!(!g.io_allowed());
                }
            }
        }
        let mut g = Gate {
            phase: Phase::Body,
            authenticated: true,
            incomplete: false,
        };
        g.short_http();
        assert_eq!(g.fail(Outcome::Timeout), Outcome::HttpIncomplete);
    }

    #[test]
    fn standard_verifier_checks_fixture_chain_signature_name_time_and_der() {
        use rustls::{
            client::{WebPkiServerVerifier, danger::ServerCertVerifier},
            pki_types::UnixTime,
        };
        use std::{path::PathBuf, time::Duration};
        let root = PathBuf::from(
            std::env::var("ABSD_TLS_ROOT_DER")
                .expect("sealed public PKI required before host tests"),
        );
        let directory = root.parent().unwrap();
        let anchor: u64 = std::env::var("ABSD_TLS_UNIX_SECONDS")
            .expect("owner fixture time required")
            .parse()
            .unwrap();
        let now = UnixTime::since_unix_epoch(Duration::from_secs(anchor));
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(std::fs::read(&root).unwrap()))
            .unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();
        let name = ServerName::try_from(crate::SERVER_NAME).unwrap();
        for (file, expected) in [
            ("valid.der", None),
            ("untrusted.der", Some("UNKNOWN_ISSUER")),
            ("signature-failure.der", Some("BAD_SIGNATURE")),
            ("wrong-name.der", Some("WRONG_NAME")),
            ("expired.der", Some("EXPIRED")),
            ("future.der", Some("NOT_YET_VALID")),
        ] {
            let leaf = CertificateDer::from(std::fs::read(directory.join(file)).unwrap());
            let result = verifier.verify_server_cert(&leaf, &[], &name, &[], now);
            match expected {
                None => {
                    assert!(result.is_ok(), "{file}: {result:?}");
                }
                Some(code) => {
                    let error = result.unwrap_err();
                    assert_eq!(
                        classify(&error),
                        (Outcome::Certificate, code),
                        "{file}: {error:?}"
                    );
                }
            }
        }
        let malformed = CertificateDer::from(vec![0x30, 0x01, 0x00]);
        assert!(RootCertStore::empty().add(malformed.clone()).is_err());
        let valid = CertificateDer::from(std::fs::read(directory.join("valid.der")).unwrap());
        // The direct issuer is already trusted. An unused malformed intermediate
        // may be ignored; this observation is never a malformed-chain refusal claim.
        match verifier.verify_server_cert(&valid, &[malformed.clone()], &name, &[], now) {
            Ok(_) => println!("TLS HOST UNUSED MALFORMED INTERMEDIATE IGNORED"),
            Err(error) => {
                assert_eq!(classify(&error).0, Outcome::Certificate);
                println!("TLS HOST UNUSED MALFORMED INTERMEDIATE REFUSED {:?}", error);
            }
        }
        let error = verifier
            .verify_server_cert(&malformed, &[], &name, &[], now)
            .unwrap_err();
        assert_eq!(classify(&error).0, Outcome::Certificate);
    }

    #[test]
    fn invalid_local_inputs_drop_owned_pipe_without_connect_or_any_ipc() {
        use std::{cell::Cell, rc::Rc};
        struct NoIo(Rc<Cell<bool>>);
        impl Pipe for NoIo {
            fn read(&mut self, _: &mut [u8]) -> Result<Option<usize>, i64> {
                panic!("input refusal must precede READ")
            }
            fn write(&mut self, _: &[u8]) -> Result<Option<usize>, i64> {
                panic!("input refusal must precede CONNECT")
            }
            fn now_ms(&self) -> u64 {
                100
            }
        }
        impl Drop for NoIo {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let root = std::fs::read(
            std::env::var("ABSD_TLS_ROOT_DER")
                .expect("sealed public PKI required before host tests"),
        )
        .unwrap();
        let hooks = Hooks {
            now_ms: || 100,
            pause_ms: |_| {},
            cancelled: || false,
            io_event: |_| panic!("unexpected I/O event"),
            phase_event: |_| {},
        };
        let baseline = Settings {
            unix_seconds: Some(1_700_000_000),
            child_start_ms: 100,
            grant_expiry_ms: 15_100,
            expected_body_len: 0,
        };
        let oversized_root = [0u8; 4097];
        for (settings, bytes, expected) in [
            (baseline, &b"bad DER"[..], Outcome::Config),
            (baseline, &b""[..], Outcome::Config),
            (baseline, &oversized_root[..], Outcome::Config),
            (
                Settings {
                    unix_seconds: None,
                    ..baseline
                },
                &root[..],
                Outcome::Time,
            ),
            (
                Settings {
                    expected_body_len: 16385,
                    ..baseline
                },
                &root[..],
                Outcome::Config,
            ),
            (
                Settings {
                    grant_expiry_ms: 100,
                    ..baseline
                },
                &root[..],
                Outcome::Timeout,
            ),
            (
                Settings {
                    child_start_ms: 101,
                    ..baseline
                },
                &root[..],
                Outcome::Clock,
            ),
        ] {
            let dropped = Rc::new(Cell::new(false));
            let report = run(NoIo(dropped.clone()), bytes, settings, hooks);
            assert_eq!(report.outcome, expected);
            assert_eq!(report.phase, Phase::Fenced);
            assert!(dropped.get());
            assert!(report.metrics.pipe_fenced);
            assert_eq!(report.metrics.connect_calls, 0);
            assert_eq!(report.http_emitted, 0);
            assert_eq!(report.preauth_http_emitted, 0);
        }
    }
}
