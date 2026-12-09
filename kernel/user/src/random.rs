#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Unavailable,
    /// Draw retries or the bounded per-launcher history are exhausted.
    Exhausted,
    /// Either word was already handed out by this launcher.
    Repeated,
}

/// All-zero and all-one words are what a failed RDRAND leaves behind while
/// still reporting success (the known fault of some AMD parts after resume),
/// and a second word equal to the first is the same symptom. They are treated
/// as failed draws, inside the same ten tries.
fn plausible(value: u64, earlier: Option<u64>) -> bool {
    value != 0 && value != u64::MAX && earlier != Some(value)
}

pub fn fill_with(
    supported: bool,
    mut draw: impl FnMut() -> Option<u64>,
) -> Result<[u8; 16], Error> {
    if !supported {
        return Err(Error::Unavailable);
    }
    let mut output = [0_u8; 16];
    let mut earlier = None;
    for chunk in output.as_chunks_mut::<8>().0 {
        let mut value = None;
        for _ in 0..10 {
            if let Some(drawn) = draw()
                && plausible(drawn, earlier)
            {
                value = Some(drawn);
                break;
            }
        }
        let Some(value) = value else {
            return Err(Error::Exhausted);
        };
        chunk.copy_from_slice(&value.to_le_bytes());
        earlier = Some(value);
    }
    Ok(output)
}

/// One launcher's `AT_RANDOM` values. Neither returned 64-bit word may
/// repeat any earlier word, even in the other position. Keep all 64 pairs;
/// on capacity exhaustion refuse instead of forgetting history. This covers
/// the finite development launchers without allocation or kernel entropy.
pub struct ChildRandom {
    history: [[u64; 2]; 64],
    len: usize,
}

impl ChildRandom {
    pub const fn new() -> Self {
        Self {
            history: [[0; 2]; 64],
            len: 0,
        }
    }

    pub fn next_with(
        &mut self,
        supported: bool,
        draw: impl FnMut() -> Option<u64>,
    ) -> Result<[u8; 16], Error> {
        if self.len == self.history.len() {
            return Err(Error::Exhausted);
        }
        let value = fill_with(supported, draw)?;
        let words = [
            u64::from_le_bytes(value[..8].try_into().unwrap()),
            u64::from_le_bytes(value[8..].try_into().unwrap()),
        ];
        if self.history[..self.len]
            .iter()
            .any(|prior| words.iter().any(|word| prior.contains(word)))
        {
            return Err(Error::Repeated);
        }
        self.history[self.len] = words;
        self.len += 1;
        Ok(value)
    }

    /// Draws the next child's value from RDRAND.
    pub fn next_child(&mut self) -> Result<[u8; 16], Error> {
        #[cfg(target_arch = "x86_64")]
        {
            self.next_with(supported(), draw)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Err(Error::Unavailable)
        }
    }
}

impl Default for ChildRandom {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_arch = "x86_64")]
fn supported() -> bool {
    core::arch::x86_64::__cpuid(1).ecx & (1 << 30) != 0
}

#[cfg(target_arch = "x86_64")]
fn draw() -> Option<u64> {
    let value: u64;
    let ok: u8;
    unsafe {
        core::arch::asm!("rdrand {value}", "setc {ok}", value = out(reg) value, ok = out(reg_byte) ok, options(nomem, nostack));
    }
    (ok == 1).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::{ChildRandom, Error, fill_with};

    #[test]
    fn stuck_all_ones_all_zero_and_repeated_words_are_failed_draws() {
        // The AMD fault: carry set, value all ones, forever.
        for stuck in [u64::MAX, 0] {
            let mut calls = 0;
            assert_eq!(
                fill_with(true, || {
                    calls += 1;
                    Some(stuck)
                }),
                Err(Error::Exhausted)
            );
            assert_eq!(calls, 10);
        }
        // A constant that is neither: the first word is taken, the second
        // can never differ from it.
        let mut calls = 0;
        assert_eq!(
            fill_with(true, || {
                calls += 1;
                Some(0x1234)
            }),
            Err(Error::Exhausted)
        );
        assert_eq!(calls, 11);
        // Degenerate words inside the ten tries are skipped, not used.
        let mut words = [u64::MAX, 0, 5, 5, u64::MAX, 6].into_iter();
        let output = fill_with(true, || words.next()).unwrap();
        assert_eq!(&output[..8], &5_u64.to_le_bytes());
        assert_eq!(&output[8..], &6_u64.to_le_bytes());
    }

    #[test]
    fn every_child_gets_its_own_value_and_a_repeat_is_refused() {
        let mut next = 0_u64;
        let mut counter = || {
            next += 1;
            Some(next)
        };
        let mut children = ChildRandom::new();
        let first = children.next_with(true, &mut counter).unwrap();
        let second = children.next_with(true, &mut counter).unwrap();
        assert_ne!(first, second);
        // A generator that replays the previous child's two words.
        let mut replay = [3_u64, 4].into_iter();
        assert_eq!(
            children.next_with(true, || replay.next()),
            Err(Error::Repeated)
        );
        assert_eq!(
            children.next_with(false, &mut counter),
            Err(Error::Unavailable)
        );
        assert!(children.next_with(true, &mut counter).is_ok());
    }

    #[test]
    fn nonconsecutive_pairs_and_either_reused_guard_are_refused() {
        let mut children = ChildRandom::new();
        for pair in [[11, 12], [21, 22]] {
            let mut words = pair.into_iter();
            assert!(children.next_with(true, || words.next()).is_ok());
        }
        for pair in [[11, 12], [11, 31], [31, 12], [22, 31], [31, 21]] {
            let mut words = pair.into_iter();
            assert_eq!(
                children.next_with(true, || words.next()),
                Err(Error::Repeated),
                "replayed pair or word: {pair:?}"
            );
        }
        // Refusals must retain older history and must not consume new words.
        let mut words = [31, 32].into_iter();
        assert!(children.next_with(true, || words.next()).is_ok());
        let mut words = [11, 12].into_iter();
        assert_eq!(
            children.next_with(true, || words.next()),
            Err(Error::Repeated)
        );
    }

    #[test]
    fn full_history_refuses_instead_of_forgetting_a_child() {
        let mut children = ChildRandom::new();
        let mut word = 0;
        for _ in 0..64 {
            assert!(
                children
                    .next_with(true, || {
                        word += 1;
                        Some(word)
                    })
                    .is_ok()
            );
        }
        let mut calls = 0;
        assert_eq!(
            children.next_with(true, || {
                calls += 1;
                Some(200 + calls)
            }),
            Err(Error::Exhausted)
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn unavailable_and_repeated_failure_are_explicit() {
        assert_eq!(fill_with(false, || Some(7)), Err(Error::Unavailable));
        let mut calls = 0;
        assert_eq!(
            fill_with(true, || {
                calls += 1;
                None
            }),
            Err(Error::Exhausted)
        );
        assert_eq!(calls, 10);
    }

    #[test]
    fn two_successful_draws_fill_exactly_sixteen_bytes() {
        let mut calls = 0;
        let output = fill_with(true, || {
            calls += 1;
            (calls > 2).then_some(calls as u64)
        })
        .unwrap();
        assert_eq!(calls, 4);
        assert_eq!(&output[..8], &3_u64.to_le_bytes());
        assert_eq!(&output[8..], &4_u64.to_le_bytes());
    }
}
