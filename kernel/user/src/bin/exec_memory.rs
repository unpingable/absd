//! Native runtime-code consumer: write, RX, call, RW, repeat.
#![no_std]
#![no_main]

use absd_user::broker::{MAX_STARTUP_BYTES, ROLE_STDIN, Startup, read_to_end};
use absd_user::{Error, MultiStart, Pipe, close, map, protect, unmap};

absd_user::multi_entry!(main);

fn input_handle(start: &MultiStart<'_>) -> Result<u64, ()> {
    let first = *start.handles.first().ok_or(())?;
    if matches!(start.handles.len(), 2 | 4) {
        return Ok(first);
    }
    let mut record = [0u8; MAX_STARTUP_BYTES];
    let length = read_to_end(Pipe::from_raw(first), &mut record).map_err(|_| ())?;
    let startup = Startup::parse(&record[..length], start.handles.len()).ok_or(())?;
    let index = startup.role(ROLE_STDIN, 0).ok_or(())?;
    close(first).map_err(|_| ())?;
    Ok(start.handles[index])
}

fn main(start: MultiStart<'_>) -> i32 {
    let console = start.console;
    let input_raw = match input_handle(&start) {
        Ok(handle) => handle,
        Err(()) => {
            let _ = console.write_str("EXECMEM FAILED input\n");
            return 1;
        }
    };
    let input = Pipe::from_raw(input_raw);
    let mut bytes = [0u8; 128];
    loop {
        match input.read_once(&mut bytes) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => {
                let _ = console.write_str("EXECMEM FAILED input\n");
                return 1;
            }
        }
    }
    let address = match map(1) {
        Ok(address) => address,
        Err(_) => {
            let _ = console.write_str("EXECMEM FAILED map\n");
            return 1;
        }
    };
    let mut code = [0xb8, 42, 0, 0, 0, 0xc3];
    for (index, byte) in code.iter_mut().enumerate() {
        unsafe { address.add(index).write(*byte) };
    }
    match protect(address, 1, true) {
        Ok(()) => {}
        Err(Error::Rights) => {
            let _ = console.write_str("EXECMEM REFUSED authority=-1\n");
            return 0;
        }
        Err(_) => {
            let _ = console.write_str("EXECMEM FAILED protect-rx\n");
            return 1;
        }
    }
    if protect(address, 1, false).is_err() {
        let _ = console.write_str("EXECMEM FAILED protect-rw\n");
        return 1;
    }
    for (bad_address, pages) in [(unsafe { address.add(1) }, 1), (address, 0), (address, 2)] {
        match protect(bad_address, pages, true) {
            Err(Error::Invalid) => {}
            _ => {
                let _ = console.write_str("EXECMEM FAILED invalid-refusal\n");
                return 1;
            }
        }
    }
    for expected in [42u32, 43] {
        if protect(address, 1, true).is_err() {
            let _ = console.write_str("EXECMEM FAILED protect-rx\n");
            return 1;
        }
        let function: extern "C" fn() -> u32 = unsafe { core::mem::transmute(address) };
        if function() != expected {
            let _ = console.write_str("EXECMEM FAILED call\n");
            return 1;
        }
        if protect(address, 1, false).is_err() {
            let _ = console.write_str("EXECMEM FAILED protect-rw\n");
            return 1;
        }
        unsafe { address.add(1).write(expected as u8 + 1) };
        for (index, byte) in code.iter().enumerate() {
            if index != 1 && unsafe { address.add(index).read() } != *byte {
                let _ = console.write_str("EXECMEM FAILED contents\n");
                return 1;
            }
        }
    }
    if unmap(address, 1).is_err() {
        let _ = console.write_str("EXECMEM FAILED unmap\n");
        return 1;
    }
    let _ = console.write_str("EXECMEM OK cycles=2\n");
    0
}
