#![feature(restricted_std)]

#[path = "../item_command.rs"]
mod item_command;

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<_> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [help] if matches!(help.as_str(), "-h" | "--help")) {
        println!("usage: who {}", item_command::USAGE);
        return;
    }
    item_command::run(absd_runtime::observation::item::Question::Who, &args);
}
