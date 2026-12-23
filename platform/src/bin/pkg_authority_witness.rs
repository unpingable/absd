#![cfg_attr(target_os = "absd", feature(restricted_std))]
#![allow(unexpected_cfgs)]

#[cfg(target_os = "absd")]
fn present(mask: u64, role: u8) -> bool {
    mask & (1 << role) != 0
}

#[cfg(target_os = "absd")]
fn main() {
    absd_runtime::link_anchor();
    let mask = absd_runtime::startup_role_mask();
    let roles = [
        ("stdin", absd_runtime::startup_role::STDIN),
        ("stdout", absd_runtime::startup_role::STDOUT),
        ("stderr", absd_runtime::startup_role::STDERR),
        ("terminal", absd_runtime::startup_role::TERMINAL),
        ("fs", absd_runtime::startup_role::FS),
        ("fs-request", absd_runtime::startup_role::FS_REQUEST),
        ("fs-reply", absd_runtime::startup_role::FS_REPLY),
        ("session-events", absd_runtime::startup_role::SESSION_EVENTS),
        ("session-requests", absd_runtime::startup_role::SESSION_REQUESTS),
        ("foreground-events", absd_runtime::startup_role::FOREGROUND_EVENTS),
        ("foreground-requests", absd_runtime::startup_role::FOREGROUND_REQUESTS),
        ("net-requests", absd_runtime::startup_role::NET_REQUESTS),
        ("net-replies", absd_runtime::startup_role::NET_REPLIES),
        ("diagnostics", absd_runtime::startup_role::DIAGNOSTICS),
    ];
    for (name, role) in roles {
        println!("role {name}={}", present(mask, role));
    }
    println!("role console={}", absd_runtime::startup_console_present());
    let display_present = absd_runtime::startup_display_present();
    println!("role display={display_present}");
    let filesystem = std::fs::read("/etc/motd").err();
    println!("filesystem-open={}", filesystem.as_ref().map_or_else(|| "unexpected-success".to_owned(), |error| format!("refused-{error}")));
    let network = absd_runtime::netchan::channel(0);
    println!("network-request={}", if network.is_none() { "refused-no-channel" } else { "unexpected-channel" });
    let spawn_denied = absd_runtime::process::lacks_spawn_right();
    println!("spawn-right={}", if spawn_denied { "refused" } else { "unexpected-right" });
    let expected = (1 << absd_runtime::startup_role::STDIN)
        | (1 << absd_runtime::startup_role::STDOUT)
        | (1 << absd_runtime::startup_role::STDERR)
        | if present(mask, absd_runtime::startup_role::TERMINAL) { 1 << absd_runtime::startup_role::TERMINAL } else { 0 };
    let okay = mask == expected
        && present(mask, absd_runtime::startup_role::TERMINAL) == absd_runtime::terminal::size().is_some()
        && absd_runtime::startup_console_present()
        && !display_present
        && filesystem.is_some()
        && network.is_none()
        && spawn_denied;
    println!("authority-witness={}", if okay { "PASS" } else { "FAIL" });
    std::process::exit(if okay { 0 } else { 1 });
}


#[cfg(not(target_os = "absd"))]
fn main() {
    eprintln!("pkg-authority-witness runs only as a native ABSD package");
    std::process::exit(2);
}
