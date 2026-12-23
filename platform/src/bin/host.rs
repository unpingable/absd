#![feature(restricted_std)]
//! IPv4 name lookup through the session's existing application resolver.
use absd_net::appnet::{self, Error, Refusal};
use std::io::Write;

fn lookup(
    args: &[String],
    resolve: impl FnOnce(&str) -> Result<Vec<[u8; 4]>, Error>,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let [name] = args else {
        return Err((2, "usage: net host NAME".into()));
    };
    let name = appnet::normalize_name(name).ok_or_else(|| {
        (
            2,
            "expected a DNS name, for example net host example.org".into(),
        )
    })?;
    let answers = resolve(&name).map_err(|error| match error {
        Error::Refused(Refusal::Resolve, code) => {
            (1, format!("{name}: {}", appnet::dns_text(code)))
        }
        Error::Refused(reason, _) => (3, format!("{name}: {}", reason.text())),
        Error::Channel(code) => (4, format!("resolver channel unavailable ({code})")),
        Error::Stream(_) => (4, "resolver transport failed".into()),
    })?;
    if answers.is_empty() {
        return Err((1, format!("{name}: no IPv4 address")));
    }
    for [a, b, c, d] in answers {
        writeln!(out, "{name} has address {a}.{b}.{c}.{d}")
            .map_err(|e| (5, format!("output: {e}")))?;
    }
    Ok(())
}

#[cfg(target_os = "absd")]
fn main() {
    use absd_net::datagram::channel::KernelPipe;
    absd_runtime::link_anchor();
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = lookup(
        &args,
        |name| {
            let (requests, replies) = absd_runtime::netchan::channel(0).unwrap_or_else(|| {
                eprintln!("host: run as net host NAME to use the session resolver");
                std::process::exit(2)
            });
            let mut client = appnet::Client::attach(
                KernelPipe {
                    request_reader: replies,
                    reply_writer: requests,
                },
                |_| absd_runtime::sleep_ticks(1),
                5_000,
            )?;
            client.resolve(name)
        },
        &mut std::io::stdout().lock(),
    );
    if let Err((code, reason)) = result {
        eprintln!("host: {reason}");
        std::process::exit(code);
    }
}

#[cfg(not(target_os = "absd"))]
fn main() {
    eprintln!("host: requires an ABSD network channel");
    std::process::exit(2)
}

#[test]
fn uses_canonical_names_and_all_answers() {
    let mut out = Vec::new();
    lookup(
        &["ExAmPle.Org.".into()],
        |name| {
            assert_eq!(name, "example.org");
            Ok(vec![[192, 0, 2, 1], [192, 0, 2, 2]])
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(
        out,
        b"example.org has address 192.0.2.1\nexample.org has address 192.0.2.2\n"
    );
}

#[test]
fn invalid_and_unresolved_names_never_produce_an_answer() {
    let mut out = Vec::new();
    for bad in ["-x", "192.0.2.1", "name\nother"] {
        assert_eq!(
            lookup(&[bad.into()], |_| panic!(), &mut out).unwrap_err().0,
            2
        );
    }
    let args = ["example.org".into()];
    assert_eq!(lookup(&args, |_| Ok(vec![]), &mut out).unwrap_err().0, 1);
    assert_eq!(
        lookup(&args, |_| Err(Error::Channel(-1)), &mut out)
            .unwrap_err()
            .0,
        4
    );
    assert!(out.is_empty());
}
