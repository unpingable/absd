//! Supervisor side of foreign wire version 3 (`absd_abi::foreign`): one
//! request and reply record for every personality. The supervised memory,
//! region and thread-pointer calls in `linux` and `declared` take the
//! request id of either wire version.
use absd_abi::foreign::{
    FOREIGN_V3_REPLY_BYTES, FOREIGN_V3_REQUEST_BYTES, ForeignReplyV3, ForeignRequestV3,
    SUPERVISED_COPY_FROM_CHILD, SUPERVISED_COPY_MAX_BYTES, SUPERVISED_COPY_TO_CHILD,
    SupervisedCopy,
};
use absd_abi::syscall::{
    SYS_FOREIGN_READ, SYS_FOREIGN_REPLY, SYS_SUPERVISED_MEMORY, SYS_WAIT_OUTCOME_PC,
};

/// The child's pending request, or `Error::Again` while it has none.
pub fn read(child: u64) -> Result<ForeignRequestV3, crate::Error> {
    let mut bytes = [0_u8; FOREIGN_V3_REQUEST_BYTES];
    crate::result(unsafe {
        crate::syscall3(SYS_FOREIGN_READ, child, bytes.as_mut_ptr() as u64, 0)
    })?;
    ForeignRequestV3::from_bytes(&bytes).ok_or(crate::Error::Invalid)
}

pub fn reply(child: u64, reply: &ForeignReplyV3) -> Result<(), crate::Error> {
    let bytes: [u8; FOREIGN_V3_REPLY_BYTES] = reply.to_bytes();
    crate::result(unsafe { crate::syscall3(SYS_FOREIGN_REPLY, child, bytes.as_ptr() as u64, 0) })?;
    Ok(())
}

/// `wait` for a child, also returning the PC of a fault (zero otherwise):
/// what a supervisor needs to say where its child died.
pub fn wait_outcome_pc(
    child: crate::Child,
    ticks: u64,
) -> Result<(crate::Outcome, u64), crate::Error> {
    let mut record = [0_u64; 5];
    crate::result(unsafe {
        crate::syscall3(
            SYS_WAIT_OUTCOME_PC,
            child.raw(),
            record.as_mut_ptr() as u64,
            ticks,
        )
    })?;
    let outcome = crate::Outcome::from_words([record[0], record[1], record[2], record[3]])
        .ok_or(crate::Error::Invalid)?;
    Ok((outcome, record[4]))
}

/// One supervised copy of at most `SUPERVISED_COPY_MAX_BYTES`: all of it or,
/// on an error, none of it.
fn copy_piece(
    child: u64,
    operation: u64,
    request_id: u64,
    address: u64,
    buffer: u64,
    bytes: usize,
) -> Result<(), crate::Error> {
    let record = SupervisedCopy {
        operation,
        bytes: bytes as u64,
        request_id,
        buffer,
    }
    .to_bytes();
    crate::result(unsafe {
        crate::syscall3(
            SYS_SUPERVISED_MEMORY,
            child,
            address,
            record.as_ptr() as u64,
        )
    })?;
    Ok(())
}

/// Copies `out.len()` bytes of the parked child's memory at `address`. A
/// copy longer than one call's bound is several calls; when one fails, the
/// pieces before it have already arrived.
pub fn copy_from_child(
    child: u64,
    request_id: u64,
    address: u64,
    out: &mut [u8],
) -> Result<(), crate::Error> {
    for (index, piece) in out
        .chunks_mut(SUPERVISED_COPY_MAX_BYTES as usize)
        .enumerate()
    {
        let at = address
            .checked_add((index as u64) * SUPERVISED_COPY_MAX_BYTES)
            .ok_or(crate::Error::Fault)?;
        copy_piece(
            child,
            SUPERVISED_COPY_FROM_CHILD,
            request_id,
            at,
            piece.as_mut_ptr() as u64,
            piece.len(),
        )?;
    }
    Ok(())
}

/// Copies `bytes` into the parked child's memory at `address`, with the
/// same piecewise behaviour as [`copy_from_child`].
pub fn copy_to_child(
    child: u64,
    request_id: u64,
    address: u64,
    bytes: &[u8],
) -> Result<(), crate::Error> {
    for (index, piece) in bytes.chunks(SUPERVISED_COPY_MAX_BYTES as usize).enumerate() {
        let at = address
            .checked_add((index as u64) * SUPERVISED_COPY_MAX_BYTES)
            .ok_or(crate::Error::Fault)?;
        copy_piece(
            child,
            SUPERVISED_COPY_TO_CHILD,
            request_id,
            at,
            piece.as_ptr() as u64,
            piece.len(),
        )?;
    }
    Ok(())
}
