pub use std::ptr;
mod sys { pub mod pal {
    // Host substitute for the target's existing process-only SYS_EXIT adapter.
    pub fn abort_internal() -> ! { std::process::exit(101) }
} }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_stderr_write(ptr: *const u8, len: usize) -> isize {
    use std::io::Write;
    std::io::stderr().write(unsafe { std::slice::from_raw_parts(ptr, len) })
        .map(|n| n as isize).unwrap_or(-1)
}
/* RUNTIME_MODULE */
mod pal { include!("pal.rs"); }

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let mode: usize = args[1].parse().unwrap();
    let len: usize = args[2].parse().unwrap();
    test_arch::configure(mode);
    let mut bytes = vec![0xa5; len];
    if args[3] == "adapter" {
        pal::fill_bytes(&mut bytes);
        println!("ADAPTER RETURNED");
    } else {
        let result = runtime_random::fill(&mut bytes);
        if len == 0 {
            result.unwrap(); assert_eq!(test_arch::calls(), 0);
        } else if mode == 1 {
            assert!(result.is_err()); assert_eq!(test_arch::calls(), 0);
        } else if mode == 3 {
            assert!(result.is_err()); assert_eq!(test_arch::calls(), 18);
            assert_eq!(bytes, vec![0xa5; len]);
        } else if mode == 4 {
            assert!(result.is_err(), "partial fill falsely reported success");
            assert_eq!(test_arch::calls(), 19);
            assert_eq!(&bytes[..8], &[0x11; 8]);
            assert!(bytes[8..].iter().all(|b| *b == 0xa5));
        } else {
            result.unwrap();
            assert_eq!(test_arch::calls(), 8 + len.div_ceil(8) + usize::from(mode == 2));
        }
    }
    if len != 0 && !matches!(mode, 1 | 3 | 4) {
        let expected = if mode == 5 { vec![0; len] } else {
            [vec![0x11; 8], vec![0x22; 8], vec![0x33; 8]].concat()[..len].to_vec()
        };
        assert_eq!(bytes, expected);
    }
}
