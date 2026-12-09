use std::sync::Mutex;
use std::vec::Vec;

pub struct Script {
    pub emitted: Vec<u8>,
    pub calls: Vec<usize>,
    pub fail_call: Option<usize>,
    pub short_call: Option<(usize, usize)>,
}

impl Script {
    fn new() -> Self {
        Self {
            emitted: Vec::new(),
            calls: Vec::new(),
            fail_call: None,
            short_call: None,
        }
    }
}

static SCRIPT: Mutex<Option<Script>> = Mutex::new(None);

pub fn dispatch(number: u64, _a0: u64, a1: u64, a2: u64) -> i64 {
    assert_eq!(number, absd_abi::syscall::SYS_WRITE);
    let mut guard = SCRIPT.lock().unwrap();
    let script = guard.as_mut().unwrap();
    script.calls.push(a2 as usize);
    let call = script.calls.len();
    if script.fail_call == Some(call) {
        return crate::Error::Io.code();
    }
    let count = script
        .short_call
        .filter(|(at, _)| *at == call)
        .map_or(a2 as usize, |(_, count)| count);
    assert!(count <= a2 as usize);
    let bytes = unsafe { core::slice::from_raw_parts(a1 as *const u8, count) };
    script.emitted.extend_from_slice(bytes);
    count as i64
}

fn scripted(script: Script, body: impl FnOnce()) -> Script {
    *SCRIPT.lock().unwrap() = Some(script);
    body();
    SCRIPT.lock().unwrap().take().unwrap()
}

#[test]
fn console_write_count_crosses_the_kernel_ceiling_and_keeps_short_counts() {
    let source = (0..65_537)
        .map(|index| (index * 37 + index / 256 + index / 65_536 + 11) as u8)
        .collect::<Vec<_>>();
    assert_ne!(&source[..256], &source[256..512]);
    assert_ne!(source[0], source[65_536]);
    let mut result = Ok(0);
    let script = scripted(Script::new(), || {
        result = crate::Console::from_raw(9).write_count(&source);
    });
    assert_eq!(result, Ok(source.len()));
    assert_eq!(script.emitted, source);
    assert_eq!(script.calls.len(), 257);
    assert!(script.calls[..256].iter().all(|count| *count == 256));
    assert_eq!(script.calls[256], 1);

    let source = (0..300).map(|index| index as u8).collect::<Vec<_>>();
    let mut failing = Script::new();
    failing.fail_call = Some(2);
    let mut result = Ok(0);
    let script = scripted(failing, || {
        result = crate::Console::from_raw(9).write_count(&source);
    });
    assert_eq!(result, Ok(256));
    assert_eq!(script.emitted, source[..256]);
    assert_eq!(script.calls, [256, 44]);

    let mut short = Script::new();
    short.short_call = Some((1, 17));
    let mut result = Ok(0);
    let script = scripted(short, || {
        result = crate::Console::from_raw(9).write_count(&source);
    });
    assert_eq!(result, Ok(17));
    assert_eq!(script.emitted, source[..17]);
    assert_eq!(script.calls, [256]);

    let mut failing = Script::new();
    failing.fail_call = Some(1);
    let mut result = Ok(0);
    let script = scripted(failing, || {
        result = crate::Console::from_raw(9).write_count(&source);
    });
    assert_eq!(result, Err(crate::Error::Io));
    assert!(script.emitted.is_empty());
    assert_eq!(script.calls, [256]);
}
