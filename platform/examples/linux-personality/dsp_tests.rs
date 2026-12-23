use super::*;

const SPEED: u64 = 0xc004_5002;
const SETFMT: u64 = 0xc004_5005;
const CHANNELS: u64 = 0xc004_5006;
const SETFRAGMENT: u64 = 0xc004_500a;
const GETOSPACE: u64 = 0x8010_500c;

struct Memory {
    bytes: [u8; 4096],
    writable: bool,
}

impl Memory {
    fn new() -> Self {
        Self {
            bytes: [0x5a; 4096],
            writable: true,
        }
    }

    fn exchange(&mut self, dsp: &mut Dsp, command: u64, value: u32) -> Result<u32, i64> {
        self.bytes[..4].copy_from_slice(&value.to_le_bytes());
        dsp.ioctl(self, command, 0)?;
        Ok(u32::from_le_bytes(self.bytes[..4].try_into().unwrap()))
    }
}

impl ChildMemory for Memory {
    fn read(&mut self, address: u64, output: &mut [u8]) -> Result<(), i64> {
        let end = address.checked_add(output.len() as u64).ok_or(-14)?;
        output.copy_from_slice(self.bytes.get(address as usize..end as usize).ok_or(-14)?);
        Ok(())
    }

    fn check_write(&mut self, address: u64, len: usize) -> Result<(), i64> {
        let end = address.checked_add(len as u64).ok_or(-14)?;
        if self.writable && end <= self.bytes.len() as u64 {
            Ok(())
        } else {
            Err(-14)
        }
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), i64> {
        self.check_write(address, bytes.len())?;
        self.bytes[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }
}

#[test]
fn negotiating_only_the_doom_format_uses_exact_linux_ioctl_words() {
    let mut dsp = Dsp::default();
    let mut mem = Memory::new();
    for (command, input, expected) in [
        (SETFMT, 0, Ok(16)),
        (SETFMT, 16, Ok(16)),
        (SETFMT, 8, Err(-22)),
        (CHANNELS, 2, Ok(2)),
        (CHANNELS, 1, Err(-22)),
        (SPEED, 48_000, Ok(48_000)),
        (SPEED, u32::MAX, Err(-22)),
    ] {
        assert_eq!(mem.exchange(&mut dsp, command, input), expected);
    }
    for command in [SETFMT | (1 << 32), SETFMT ^ (1 << 16), 0x8004_500b] {
        assert_eq!(dsp.ioctl(&mut mem, command, u64::MAX), Err(-25));
    }
    assert_eq!(dsp.ioctl(&mut mem, SPEED, u64::MAX), Err(-14));
}

#[test]
fn fragment_hint_is_bounded_and_committed_only_after_copyout() {
    let mut dsp = Dsp::default();
    let mut mem = Memory::new();
    assert_eq!(
        mem.exchange(&mut dsp, SETFRAGMENT, 0x0002_000a),
        Ok(0x0002_000a)
    );
    for hint in [0x0000_000a, 0x0002_0020, 0xffff_000a, 0x0003_000b] {
        assert_eq!(mem.exchange(&mut dsp, SETFRAGMENT, hint), Err(-22));
    }
    mem.writable = false;
    assert_eq!(mem.exchange(&mut dsp, SETFRAGMENT, 0x0001_0008), Err(-14));
    mem.writable = true;
    assert_eq!(dsp.ioctl(&mut mem, GETOSPACE, 4), Ok(0));
    assert_eq!(
        &mem.bytes[4..21],
        &[2, 0, 0, 0, 2, 0, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0x5a]
    );
    let no_effect = |_: &[u8]| panic!("write exceeds the negotiated window");
    assert_eq!(dsp.write(&mut mem, 0, 2052, no_effect), Err(-22));
}

#[test]
fn only_a_whole_validated_input_span_reaches_bounded_submissions() {
    let dsp = Dsp::default();
    let mut mem = Memory::new();
    let no_effect = |_: &[u8]| panic!("invalid input reached PCM");
    for (address, size, result) in [
        (u64::MAX, 0, Ok(0)),
        (0, 3, Err(-22)),
        (0, 4100, Err(-22)),
        (0, u64::MAX, Err(-22)),
        (u64::MAX - 2, 4, Err(-14)),
        (4, 4096, Err(-14)),
    ] {
        assert_eq!(dsp.write(&mut mem, address, size, no_effect), result);
    }
    for (index, byte) in mem.bytes.iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    let mut periods: Vec<Vec<u8>> = Vec::new();
    assert_eq!(
        dsp.write(&mut mem, 0, 4096, |pcm| {
            periods.push(pcm.to_vec());
            Ok(())
        }),
        Ok(4096)
    );
    assert_eq!(
        periods.iter().map(Vec::len).collect::<Vec<_>>(),
        [1920, 1920, 256]
    );
    assert_eq!(periods.concat(), mem.bytes);
}

#[test]
fn only_native_accepted_periods_are_credited_and_never_replayed() {
    let dsp = Dsp::default();
    let mut mem = Memory::new();
    assert_eq!(dsp.write(&mut mem, 0, 4096, |_| Err(-11)), Err(-11));
    assert_eq!(dsp.write(&mut mem, 0, 4096, |_| Err(-116)), Err(-19));
    let mut calls = 0;
    assert_eq!(
        dsp.write(&mut mem, 0, 4096, |_| {
            calls += 1;
            if calls == 1 { Ok(()) } else { Err(-116) }
        }),
        Ok(1920)
    );
    assert_eq!(calls, 2);
    assert_eq!(
        dsp.write(&mut mem, 1920, 4, |pcm| {
            assert_eq!(pcm, &[0x5a; 4]);
            Ok(())
        }),
        Ok(4)
    );
}
