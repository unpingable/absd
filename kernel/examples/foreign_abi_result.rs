//! Offline host model for the two observed x86-64 foreign result conventions.
//! It models no native transport, ELF admission, low-address mapping, or libc.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Personality {
    Linux,
    FreeBsd,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Trap {
    personality: Personality,
    number: u64,
    rflags: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Reply {
    personality: Personality,
    rax: u64,
    rflags: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WrongAbi {
    expected: Personality,
    actual: Personality,
}

fn encode_result(personality: Personality, result: Result<u64, u64>, rflags: u64) -> (u64, u64) {
    match (personality, result) {
        (Personality::Linux, Ok(value)) => (value, rflags),
        (Personality::Linux, Err(errno)) => (errno.wrapping_neg(), rflags),
        (Personality::FreeBsd, Ok(value)) => (value, rflags & !1),
        (Personality::FreeBsd, Err(errno)) => (errno, rflags | 1),
    }
}

fn decode_result(personality: Personality, rax: u64, rflags: u64) -> Result<u64, u64> {
    match personality {
        Personality::Linux if rax > 0xffff_ffff_ffff_f000 => Err(rax.wrapping_neg()),
        Personality::Linux => Ok(rax),
        Personality::FreeBsd if rflags & 1 != 0 => Err(rax),
        Personality::FreeBsd => Ok(rax),
    }
}

fn reply(trap: &Trap, result: Result<u64, u64>) -> Reply {
    let (rax, rflags) = encode_result(trap.personality, result, trap.rflags);
    Reply {
        personality: trap.personality,
        rax,
        rflags,
    }
}

impl Trap {
    fn decode_reply(&self, reply: &Reply) -> Result<Result<u64, u64>, WrongAbi> {
        if reply.personality != self.personality {
            return Err(WrongAbi {
                expected: self.personality,
                actual: reply.personality,
            });
        }
        Ok(decode_result(self.personality, reply.rax, reply.rflags))
    }
}

fn main() {
    let flags = 0x0000_0000_0008_08d6;
    for personality in [Personality::Linux, Personality::FreeBsd] {
        let trap = Trap {
            personality,
            number: if personality == Personality::Linux {
                1
            } else {
                4
            },
            rflags: flags,
        };
        for result in [Ok(3), Err(25)] {
            let reply = reply(&trap, result);
            assert_eq!(trap.decode_reply(&reply), Ok(result));
            println!(
                "{personality:?} {result:?} number={} rax={:#x} rflags={:#x} carry={}",
                trap.number,
                reply.rax,
                reply.rflags,
                reply.rflags & 1
            );
        }
    }

    let trap = Trap {
        personality: Personality::Linux,
        number: 1,
        rflags: flags,
    };
    let wrong = Reply {
        personality: Personality::FreeBsd,
        rax: 3,
        rflags: flags,
    };
    assert_eq!(
        trap.decode_reply(&wrong),
        Err(WrongAbi {
            expected: Personality::Linux,
            actual: Personality::FreeBsd,
        })
    );
    println!("WRONG ABI REFUSED expected=Linux actual=FreeBsd");
    println!("FOREIGN ABI RESULT HOST MODEL OK");
}

#[cfg(test)]
mod tests {
    use super::{Personality, Trap, decode_result, reply};

    const FLAGS: u64 = 0x0000_0000_0008_08d6;

    #[test]
    fn successful_replies_round_trip_and_clear_freebsd_carry() {
        for personality in [Personality::Linux, Personality::FreeBsd] {
            let trap = Trap {
                personality,
                number: 4,
                rflags: FLAGS | 1,
            };
            let reply = reply(&trap, Ok(3));
            assert_eq!(reply.personality, personality);
            assert_eq!(reply.rax, 3);
            assert_eq!(reply.rflags & !1, FLAGS);
            if personality == Personality::FreeBsd {
                assert_eq!(reply.rflags & 1, 0);
            } else {
                assert_eq!(reply.rflags & 1, 1);
            }
            assert_eq!(trap.decode_reply(&reply), Ok(Ok(3)));
        }
    }

    #[test]
    fn linux_errors_are_negative_in_rax_and_do_not_use_carry() {
        let trap = Trap {
            personality: Personality::Linux,
            number: 1,
            rflags: FLAGS | 1,
        };
        let reply = reply(&trap, Err(25));
        assert_eq!(reply.rax, -25_i64 as u64);
        assert_eq!(reply.rflags, FLAGS | 1);
        assert_eq!(trap.decode_reply(&reply), Ok(Err(25)));
        assert_eq!(
            decode_result(Personality::Linux, -4095_i64 as u64, 0),
            Err(4095)
        );
        assert_eq!(
            decode_result(Personality::Linux, -4096_i64 as u64, 1),
            Ok(-4096_i64 as u64)
        );
    }

    #[test]
    fn freebsd_errors_are_positive_in_rax_with_carry_set() {
        let trap = Trap {
            personality: Personality::FreeBsd,
            number: 4,
            rflags: FLAGS & !1,
        };
        let reply = reply(&trap, Err(25));
        assert_eq!(reply.rax, 25);
        assert_eq!(reply.rflags, FLAGS | 1);
        assert_eq!(trap.decode_reply(&reply), Ok(Err(25)));
        assert_eq!(decode_result(Personality::FreeBsd, 3, FLAGS), Ok(3));
    }

    #[test]
    fn a_reply_from_the_wrong_abi_is_refused() {
        let trap = Trap {
            personality: Personality::Linux,
            number: 1,
            rflags: FLAGS,
        };
        let wrong = super::Reply {
            personality: Personality::FreeBsd,
            rax: 3,
            rflags: FLAGS,
        };
        assert!(trap.decode_reply(&wrong).is_err());
    }
}
