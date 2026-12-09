#![feature(restricted_std)]
//! `uname [-a | -n | -r | -s]`: the system name; with `-r`, the release id this
//! program was built as (`docs/RELEASE.md`; the commands of `/bin` are the
//! selected release's, so it is the release being served; release(1) asks
//! the file server itself); with `-a`, the name, the release id, the
//! machine, the Rust target this program was built for, and the kernel's
//! PID for it. The configured node name is read from /etc/hostname.

fn hostname() -> Result<String, String> {
    match std::fs::read_to_string("/etc/hostname") {
        Ok(value) => absd_fsd::config::hostname(value.as_bytes()).map_err(str::to_string),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok("absd".into()),
        Err(error) => Err(error.to_string()),
    }
}
fn main() {
    absd_runtime::link_anchor();
    match std::env::args().nth(1).as_deref() {
        None | Some("-s") => println!("ABSD"),
        Some("-n") => match hostname() {
            Ok(name) => println!("{name}"),
            Err(error) => {
                eprintln!("uname: {error}");
                std::process::exit(1);
            }
        },
        Some("-r") => println!("{}", absd_release::RELEASE_ID),
        Some("-a") => {
            let name = match hostname() {
                Ok(name) => name,
                Err(error) => {
                    eprintln!("uname: {error}");
                    std::process::exit(1);
                }
            };
            println!(
                "ABSD {} {} {} x86_64-unknown-absd pid={}",
                name,
                absd_release::RELEASE_ID,
                std::env::consts::ARCH,
                std::process::id()
            );
        }
        Some(other) => {
            eprintln!("uname: unknown option {other}");
            std::process::exit(2);
        }
    }
}
