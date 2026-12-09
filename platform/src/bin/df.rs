#![feature(restricted_std)]
//! `df`: the space of the filesystem behind this session, as the file
//! server's format counts it (data blocks, blocks in use by the committed
//! image or by accepted changes, free blocks; metadata lives in reserved
//! regions outside them), then the mounts this session's binding sees and
//! whether each is writable here. Every mount is a view of the same one
//! filesystem, and every session shares its space: there are no quotas.
//! Needs the file server: a process with its own block handle, or none,
//! is refused.

fn refusal(code: i64) -> &'static str {
    match code {
        -2 => "this process has no file server channel",
        -11 => "this process's channel is lent to a running child",
        -13 => "the file server refused this channel",
        _ => "the file server request failed",
    }
}

#[path = "../size_units.rs"]
mod size_units;

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<_> = std::env::args().skip(1).collect();
    let human = match args.as_slice() {
        [] => false,
        [flag] if flag == "-h" => true,
        [flag] if flag == "--help" => {
            println!(
                "usage: df [-h]\nShow shared filesystem space and this session's mount access.\n-h  show space in powers of 1024"
            );
            return;
        }
        _ => {
            eprintln!("df: unexpected arguments; usage: df [-h]");
            std::process::exit(2);
        }
    };
    let result =
        absd_runtime::fsd::space().and_then(|space| Ok((space, absd_runtime::fsd::mounts()?)));
    let (space, mut mounts) = match result {
        Ok(found) => found,
        Err(code) => {
            eprintln!("df: {} ({code})", refusal(code));
            std::process::exit(1);
        }
    };
    let size = |blocks: u32| {
        let bytes = u64::from(blocks) * u64::from(space.block_bytes);
        if human {
            size_units::human_size(bytes)
        } else {
            (bytes / 1024).to_string()
        }
    };
    let Some(used) = space.data_blocks.checked_sub(space.free_blocks) else {
        eprintln!("df: file server reported more free blocks than total blocks");
        std::process::exit(1);
    };
    let percent = (u64::from(used) * 100).div_ceil(u64::from(space.data_blocks.max(1)));
    let units = if human { "     Size" } else { "1K-blocks" };
    println!("Filesystem        {units}      Used Available Use% Commit");
    println!(
        "absd:{:016x} {:>9} {:>9} {:>9} {:>3}% {}",
        space.filesystem_id,
        size(space.data_blocks),
        size(used),
        size(space.free_blocks),
        percent,
        space.commit
    );
    mounts.sort_by(|a, b| a.path.cmp(&b.path));
    println!("Mounted on        Access");
    for mount in mounts {
        println!(
            "{:<17} {}",
            String::from_utf8_lossy(&mount.path),
            if mount.writable { "rw" } else { "ro" }
        );
    }
}
