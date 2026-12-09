#![feature(restricted_std)]

fn main() {
    let address = absd_runtime::map(1);
    if address.is_null() {
        println!("EXECMEM FAILED map");
        std::process::exit(1);
    }
    let code = [0xb8, 42, 0, 0, 0, 0xc3];
    for (index, byte) in code.iter().enumerate() {
        unsafe { address.add(index).write(*byte) };
    }
    match absd_runtime::protect(address, 1, true) {
        0 => {}
        -1 => {
            println!("EXECMEM REFUSED authority=-1");
            return;
        }
        _ => {
            println!("EXECMEM FAILED protect-rx");
            std::process::exit(1);
        }
    }
    if absd_runtime::protect(address, 1, false) != 0 {
        println!("EXECMEM FAILED protect-rw");
        std::process::exit(1);
    }
    for (bad_address, pages) in [(unsafe { address.add(1) }, 1), (address, 0), (address, 2)] {
        match absd_runtime::protect(bad_address, pages, true) {
            -22 => {}
            _ => {
                println!("EXECMEM FAILED invalid-refusal");
                std::process::exit(1);
            }
        }
    }
    for expected in [42u32, 43] {
        if absd_runtime::protect(address, 1, true) != 0 {
            println!("EXECMEM FAILED protect-rx");
            std::process::exit(1);
        }
        let function: extern "C" fn() -> u32 = unsafe { core::mem::transmute(address) };
        if function() != expected {
            println!("EXECMEM FAILED call");
            std::process::exit(1);
        }
        if absd_runtime::protect(address, 1, false) != 0 {
            println!("EXECMEM FAILED protect-rw");
            std::process::exit(1);
        }
        unsafe { address.add(1).write(expected as u8 + 1) };
        for (index, byte) in code.iter().enumerate() {
            if index != 1 && unsafe { address.add(index).read() } != *byte {
                println!("EXECMEM FAILED contents");
                std::process::exit(1);
            }
        }
    }
    absd_runtime::unmap(address, 1);
    println!("EXECMEM OK cycles=2");
}
