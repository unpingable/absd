use absd_abi::foreign::{
    FOREIGN_PAYLOAD_BYTES, FOREIGN_REQUEST_BYTES, FOREIGN_V2_REPLY_BYTES, FOREIGN_V2_REQUEST_BYTES,
    ForeignReply, ForeignReplyV2, ForeignRequest, ForeignRequestV2,
};
use absd_abi::syscall::{
    SUPERVISED_MEMORY_CHECK_WRITE_V1, SUPERVISED_MEMORY_HEADER_BYTES, SUPERVISED_MEMORY_V1,
    SYS_FOREIGN_READ, SYS_FOREIGN_REPLY, SYS_SUPERVISED_MEMORY,
};

pub fn read(child: u64, request: &mut ForeignRequest) -> Result<(), crate::Error> {
    let mut bytes = [0_u8; FOREIGN_REQUEST_BYTES];
    crate::result(unsafe {
        crate::syscall3(SYS_FOREIGN_READ, child, bytes.as_mut_ptr() as u64, 0)
    })?;
    *request = ForeignRequest::from_bytes(&bytes).map_err(|_| crate::Error::Invalid)?;
    Ok(())
}

pub fn reply(child: u64, reply: &ForeignReply) -> Result<(), crate::Error> {
    let bytes = reply.to_bytes();
    crate::result(unsafe { crate::syscall3(SYS_FOREIGN_REPLY, child, bytes.as_ptr() as u64, 0) })?;
    Ok(())
}

pub fn read_v2(child: u64, request: &mut ForeignRequestV2) -> Result<(), crate::Error> {
    let mut bytes = [0_u8; FOREIGN_V2_REQUEST_BYTES];
    crate::result(unsafe {
        crate::syscall3(SYS_FOREIGN_READ, child, bytes.as_mut_ptr() as u64, 0)
    })?;
    *request = ForeignRequestV2::from_bytes(&bytes).ok_or(crate::Error::Invalid)?;
    Ok(())
}

pub fn reply_v2(child: u64, reply: &ForeignReplyV2) -> Result<(), crate::Error> {
    let bytes: [u8; FOREIGN_V2_REPLY_BYTES] = reply.to_bytes();
    crate::result(unsafe { crate::syscall3(SYS_FOREIGN_REPLY, child, bytes.as_ptr() as u64, 0) })?;
    Ok(())
}

pub fn read_memory(
    child: u64,
    request_id: u64,
    address: u64,
    output: &mut [u8],
) -> Result<usize, crate::Error> {
    let mut record = [0_u8; SUPERVISED_MEMORY_HEADER_BYTES + FOREIGN_PAYLOAD_BYTES];
    record[..8].copy_from_slice(&SUPERVISED_MEMORY_V1.to_le_bytes());
    record[8..16].copy_from_slice(&(output.len() as u64).to_le_bytes());
    record[16..24].copy_from_slice(&request_id.to_le_bytes());
    crate::result(unsafe {
        crate::syscall3(
            SYS_SUPERVISED_MEMORY,
            child,
            address,
            record.as_mut_ptr() as u64,
        )
    })?;
    let count = output.len().min(FOREIGN_PAYLOAD_BYTES);
    output.copy_from_slice(&record[SUPERVISED_MEMORY_HEADER_BYTES..][..count]);
    Ok(count)
}

pub fn check_memory_write(
    child: u64,
    request_id: u64,
    address: u64,
    length: usize,
) -> Result<(), crate::Error> {
    let mut record = [0_u8; SUPERVISED_MEMORY_HEADER_BYTES + FOREIGN_PAYLOAD_BYTES];
    record[..8].copy_from_slice(&SUPERVISED_MEMORY_CHECK_WRITE_V1.to_le_bytes());
    record[8..16].copy_from_slice(&(length as u64).to_le_bytes());
    record[16..24].copy_from_slice(&request_id.to_le_bytes());
    crate::result(unsafe {
        crate::syscall3(
            SYS_SUPERVISED_MEMORY,
            child,
            address,
            record.as_mut_ptr() as u64,
        )
    })?;
    Ok(())
}

pub struct ServicedRequest(u64);

impl Default for ServicedRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl ServicedRequest {
    pub const fn new() -> Self {
        Self(0)
    }
    pub fn begin(&mut self, request_id: u64) -> bool {
        if self.0 == request_id {
            return false;
        }
        self.0 = request_id;
        true
    }
    pub fn commit(&mut self, request_id: u64) {
        if self.0 == request_id {
            self.0 = 0;
        }
    }
}

pub fn translate(request: &ForeignRequest, mut native_write: impl FnMut(&[u8]) -> i64) -> u64 {
    const EXPECTED_UNKNOWN_ARGS: [u64; 6] = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15];
    match request.number {
        1 if request.args[0] != 1 => -9_i64 as u64,
        1 => native_write(request.payload()) as u64,
        999 if request.args != EXPECTED_UNKNOWN_ARGS => -22_i64 as u64,
        _ => -38_i64 as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::{ServicedRequest, translate};
    use absd_abi::foreign::ForeignRequest;
    use std::vec::Vec;

    #[test]
    fn serviced_request_blocks_duplicate_effects_until_commit() {
        let mut guard = ServicedRequest::new();
        let mut effects = 0;
        for _ in 0..2 {
            if guard.begin(5) {
                effects += 1;
            }
        }
        assert_eq!(effects, 1);
        guard.commit(5);
        assert!(guard.begin(6));
        assert!(!guard.begin(6));
        assert_eq!(effects, 1);
    }

    #[test]
    fn stdout_write_calls_native_once_and_returns_actual_count() {
        let mut request = ForeignRequest::new(7, 9, 1, 1, [1, 0, 3, 0, 0, 0]);
        request.set_payload(b"abc").unwrap();
        let mut writes = Vec::new();
        let result = translate(&request, |payload| {
            writes.push(payload.to_vec());
            3
        });
        assert_eq!(result, 3);
        assert_eq!(writes, [b"abc".to_vec()]);
    }

    #[test]
    fn bad_fd_and_unknown_calls_have_no_native_effect() {
        let mut bad_fd = ForeignRequest::new(7, 9, 1, 1, [99, 0, 1, 0, 0, 0]);
        bad_fd.set_payload(b"x").unwrap();
        let unknown = ForeignRequest::new(7, 9, 2, 999, [0x10, 0x11, 0x12, 0x13, 0x14, 0x15]);
        let mut calls = 0;
        assert_eq!(
            translate(&bad_fd, |_| {
                calls += 1;
                1
            }),
            -9_i64 as u64
        );
        assert_eq!(
            translate(&unknown, |_| {
                calls += 1;
                1
            }),
            -38_i64 as u64
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn native_error_and_wrong_argument_values_are_not_hidden() {
        let mut request = ForeignRequest::new(7, 9, 1, 1, [1, 0, 1, 0, 0, 0]);
        request.set_payload(b"x").unwrap();
        assert_eq!(translate(&request, |_| -5), -5_i64 as u64);
        let wrong_args = ForeignRequest::new(7, 9, 2, 999, [0; 6]);
        assert_eq!(translate(&wrong_args, |_| 0), -22_i64 as u64);
    }
}
