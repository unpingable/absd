//! Private runtime-executable-memory experiment. Not a supported ABI:
//! `KERNEL_ABI` does not change, and a kernel without the feature answers
//! `ERROR_NOT_IMPLEMENTED` to every number here.

/// `mem_seal(memory_handle, seals, 0)`: one-way object write seal.
/// The execution-conversion form requires memory manage and the process grant.
pub const SYS_MEM_SEAL: u64 = 0x7f98;
/// `mem_exec_protect(0, request, 0)`: change one whole shared mapping.
pub const SYS_EXEC_PROTECT: u64 = 0x7f9a;

/// Opt-in syscall 83 selector for a present read-only anonymous page.
pub const PROTECT_READ_ONLY: u64 = 2;
/// Opt-in syscall 83 selector for a retained anonymous page with no access.
pub const PROTECT_NONE: u64 = 3;

pub const EXEC_PROT_READ: u64 = 1;
pub const EXEC_PROT_WRITE: u64 = 2;
pub const EXEC_PROT_EXEC: u64 = 4;

/// Plain write seal. With write-capable records this returns `ERROR_AGAIN`.
pub const MEM_SEAL_WRITE: u64 = 1;
/// Also remove write from every record maximum and make those records
/// RX-capable. Requires the execute-memory process grant.
pub const MEM_SEAL_FOR_EXEC: u64 = 2;

pub const EXEC_PROTECT_REQUEST_BYTES: usize = 32;

/// What `mem_exec_protect` reads. The `subject` is the memory
/// handle and the range is exactly one of the caller's mapping records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtectRequest {
    pub subject: u64,
    pub address: u64,
    pub pages: u64,
    pub protection: u64,
}

impl ProtectRequest {
    pub fn to_bytes(self) -> [u8; EXEC_PROTECT_REQUEST_BYTES] {
        let mut bytes = [0; EXEC_PROTECT_REQUEST_BYTES];
        for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip([
            self.subject,
            self.address,
            self.pages,
            self.protection,
        ]) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: [u8; EXEC_PROTECT_REQUEST_BYTES]) -> Self {
        let word = |index: usize| {
            let mut raw = [0; 8];
            raw.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
            u64::from_le_bytes(raw)
        };
        Self {
            subject: word(0),
            address: word(1),
            pages: word(2),
            protection: word(3),
        }
    }

    pub const fn valid_protection(self) -> bool {
        matches!(self.protection, 0 | EXEC_PROT_READ)
            || self.protection == EXEC_PROT_READ | EXEC_PROT_WRITE
            || self.protection == EXEC_PROT_READ | EXEC_PROT_EXEC
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_are_pinned() {
        assert_eq!([SYS_MEM_SEAL, SYS_EXEC_PROTECT], [0x7f98, 0x7f9a]);
        assert_eq!([EXEC_PROT_READ, EXEC_PROT_WRITE, EXEC_PROT_EXEC], [1, 2, 4]);
        assert_eq!([MEM_SEAL_WRITE, MEM_SEAL_FOR_EXEC], [1, 2]);
        assert_eq!(EXEC_PROTECT_REQUEST_BYTES, 32);
    }

    #[test]
    fn request_round_trips_and_matches_the_frozen_vector() {
        let request = ProtectRequest {
            subject: 0x0102_0304_0506_0708,
            address: 0x1112_1314_1516_1718,
            pages: 0x2122_2324_2526_2728,
            protection: EXEC_PROT_READ | EXEC_PROT_EXEC,
        };
        assert_eq!(ProtectRequest::from_bytes(request.to_bytes()), request);
        let encoded = request.to_bytes();
        let hex = include_str!("../executable-memory-experiment.vector")
            .trim()
            .as_bytes();
        assert_eq!(hex.len(), encoded.len() * 2);
        for (index, byte) in encoded.iter().enumerate() {
            let pair = &hex[index * 2..index * 2 + 2];
            let expected = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
            assert_eq!(*byte, expected, "byte {index}");
        }
    }

    #[test]
    fn only_none_read_read_write_and_read_execute_are_valid() {
        for protection in [
            0,
            EXEC_PROT_READ,
            EXEC_PROT_READ | EXEC_PROT_WRITE,
            EXEC_PROT_READ | EXEC_PROT_EXEC,
        ] {
            let request = ProtectRequest {
                subject: 0,
                address: 0,
                pages: 1,
                protection,
            };
            assert!(request.valid_protection(), "{protection}");
        }
        for protection in [
            EXEC_PROT_WRITE,
            EXEC_PROT_EXEC,
            EXEC_PROT_WRITE | EXEC_PROT_EXEC,
            EXEC_PROT_READ | EXEC_PROT_WRITE | EXEC_PROT_EXEC,
            8,
            u64::MAX,
        ] {
            let request = ProtectRequest {
                subject: 0,
                address: 0,
                pages: 1,
                protection,
            };
            assert!(!request.valid_protection(), "{protection}");
        }
    }
}
