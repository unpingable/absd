#![cfg_attr(target_os = "absd", feature(restricted_std))]
#[path = "../network_native.rs"]
mod network_native;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(network_native::entry(network_native::Tool::Ifconfig, &args));
}
