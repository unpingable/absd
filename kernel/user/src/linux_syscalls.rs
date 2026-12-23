use absd_abi::declared_image::{Kind, Mutation, Permissions, Region};
use absd_abi::foreign::{ForeignReplyV3, ForeignRequestV3, SUPERVISED_COPY_MAX_BYTES};

pub const COPY_PIECE: usize = SUPERVISED_COPY_MAX_BYTES as usize;
pub const UTSNAME_BYTES: usize = 6 * 65;
const WRITE_CHECK_PIECE: usize = 256;

/// Validate the Linux request against the image's immutable permission
/// ceilings. The kernel separately checks live backing and frame ownership.
pub fn protection_request(
    regions: &[Region],
    address: u64,
    length: u64,
    prot: u64,
) -> Result<Option<Mutation>, i64> {
    const PAGE: u64 = 4096;
    if !address.is_multiple_of(PAGE) {
        return Err(-22);
    }
    // On x86, write-only and execute-only requests also permit reads.
    let permissions = match prot {
        0 => Permissions::NONE,
        1 => Permissions::READ,
        2 | 3 => Permissions::READ_WRITE,
        4 | 5 => Permissions::READ_EXECUTE,
        6 | 7 => return Err(-13),
        _ => return Err(-22),
    };
    if length == 0 {
        return Ok(None);
    }
    let pages = length.div_ceil(PAGE);
    let end = pages
        .checked_mul(PAGE)
        .and_then(|bytes| address.checked_add(bytes))
        .ok_or(-12)?;
    let mut next = address;
    while next < end {
        let region = regions
            .iter()
            .find(|region| region.kind != Kind::Guard && (region.start..region.end).contains(&next))
            .ok_or(-12)?;
        if (permissions == Permissions::READ_WRITE && region.permissions != permissions)
            || (permissions == Permissions::READ_EXECUTE
                && (region.kind != Kind::Image || region.permissions != permissions))
        {
            return Err(-13);
        }
        next = region.end;
    }
    Ok(Some(Mutation::protect(address, pages, permissions)))
}

pub trait ChildMemory {
    fn read(&mut self, address: u64, output: &mut [u8]) -> Result<(), i64>;
    fn check_write(&mut self, address: u64, bytes: usize) -> Result<(), i64>;
    fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), i64>;
}

pub struct SupervisedMemory {
    child: u64,
    request_id: u64,
    deadline: u64,
}

impl SupervisedMemory {
    pub const fn new(child: u64, request_id: u64, deadline: u64) -> Self {
        Self {
            child,
            request_id,
            deadline,
        }
    }
}

impl ChildMemory for SupervisedMemory {
    fn read(&mut self, address: u64, output: &mut [u8]) -> Result<(), i64> {
        crate::timeout_before(self.deadline).map_err(|_| -110)?;
        crate::foreign::copy_from_child(self.child, self.request_id, address, output)
            .map_err(|_| -14)
    }

    fn check_write(&mut self, address: u64, bytes: usize) -> Result<(), i64> {
        address.checked_add(bytes as u64).ok_or(-14)?;
        let mut done = 0;
        while done < bytes {
            crate::timeout_before(self.deadline).map_err(|_| -110)?;
            let piece = (bytes - done).min(WRITE_CHECK_PIECE);
            let at = address.checked_add(done as u64).ok_or(-14)?;
            crate::linux::check_memory_write(self.child, self.request_id, at, piece)
                .map_err(|_| -14)?;
            done += piece;
        }
        Ok(())
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), i64> {
        crate::timeout_before(self.deadline).map_err(|_| -110)?;
        crate::foreign::copy_to_child(self.child, self.request_id, address, bytes).map_err(|_| -14)
    }
}

pub fn linux_reply(request: &ForeignRequestV3, result: u64) -> ForeignReplyV3 {
    ForeignReplyV3::resume(request, result)
}

pub fn next_request(child: crate::Child, deadline: u64) -> Result<ForeignRequestV3, crate::Error> {
    for _ in 0..10_000 {
        crate::timeout_before(deadline)?;
        match crate::foreign::read(child.raw()) {
            Ok(request) => return Ok(request),
            Err(crate::Error::Again) => crate::yield_now(),
            Err(error) => return Err(error),
        }
    }
    Err(crate::Error::Timeout)
}

pub fn end_request(child: crate::Child, request: &ForeignRequestV3) -> Result<(), crate::Error> {
    crate::foreign::reply(
        child.raw(),
        &ForeignReplyV3::end(request, request.args[0] as i32),
    )
}

pub struct ServiceState {
    serviced: crate::linux::ServicedRequest,
    result: u64,
}

impl Default for ServiceState {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceState {
    pub const fn new() -> Self {
        Self {
            serviced: crate::linux::ServicedRequest::new(),
            result: 0,
        }
    }

    pub fn result(
        &mut self,
        request_id: u64,
        service: impl FnOnce() -> Result<u64, crate::Error>,
    ) -> Result<u64, crate::Error> {
        if self.serviced.begin(request_id) {
            self.result = service()?;
        }
        Ok(self.result)
    }

    pub fn commit_reply(
        &mut self,
        request_id: u64,
        reply: impl FnOnce() -> Result<(), crate::Error>,
        after_reply: impl FnOnce(),
    ) -> Result<(), crate::Error> {
        reply()?;
        after_reply();
        self.serviced.commit(request_id);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Iovec {
    pub address: u64,
    pub bytes: usize,
}

impl Iovec {
    pub const EMPTY: Self = Self {
        address: 0,
        bytes: 0,
    };
}

pub fn root_getcwd(size: u64, output: &mut [u8; 2]) -> Result<usize, i64> {
    if size < 2 {
        return Err(-34);
    }
    output.copy_from_slice(b"/\0");
    Ok(2)
}

pub fn seek(current: u64, offset: i64, whence: u64, file_bytes: u64) -> Result<u64, i64> {
    let base = match whence {
        0 => 0,
        1 => current,
        2 => file_bytes,
        _ => return Err(-22),
    };
    let next = i128::from(base) + i128::from(offset);
    if next < 0 {
        return Err(-22);
    }
    if next > i128::from(i64::MAX) {
        return Err(-75);
    }
    Ok(next as u64)
}

pub fn decode_iovec(record: &[u8]) -> Result<Iovec, i64> {
    let record: &[u8; 16] = record.try_into().map_err(|_| -22)?;
    let address = u64::from_le_bytes(record[..8].try_into().unwrap());
    let bytes = u64::from_le_bytes(record[8..].try_into().unwrap());
    let bytes = usize::try_from(bytes).map_err(|_| -22)?;
    Ok(Iovec { address, bytes })
}

pub fn decode_iovecs<M: ChildMemory>(
    memory: &mut M,
    address: u64,
    count: u64,
    table: &mut [u8; 256],
    iovecs: &mut [Iovec; 16],
) -> Result<usize, i64> {
    if count > 16 {
        return Err(-22);
    }
    let count = count as usize;
    if count == 0 {
        return Ok(0);
    }
    read_child(memory, address, &mut table[..count * 16])?;
    for (index, iovec) in iovecs.iter_mut().enumerate().take(count) {
        *iovec = decode_iovec(&table[index * 16..index * 16 + 16])?;
    }
    Ok(count)
}

pub fn read_child<M: ChildMemory>(
    memory: &mut M,
    address: u64,
    output: &mut [u8],
) -> Result<(), i64> {
    address.checked_add(output.len() as u64).ok_or(-14)?;
    for (index, piece) in output.chunks_mut(COPY_PIECE).enumerate() {
        let at = address
            .checked_add((index * COPY_PIECE) as u64)
            .ok_or(-14)?;
        memory.read(at, piece)?;
    }
    Ok(())
}

/// Writes a completely built fixed result only after the entire destination
/// has passed the write check. Fixed Linux structures here are at most one
/// 64 KiB supervised-copy piece.
pub fn write_child<M: ChildMemory>(memory: &mut M, address: u64, bytes: &[u8]) -> Result<(), i64> {
    memory.check_write(address, bytes.len())?;
    memory.write(address, bytes)
}

fn iovec_length_checked(iovecs: &[Iovec]) -> Result<usize, i64> {
    let mut total = 0_usize;
    for iovec in iovecs {
        total = total.checked_add(iovec.bytes).ok_or(-22)?;
        if iovec.bytes != 0 {
            iovec.address.checked_add(iovec.bytes as u64).ok_or(-14)?;
        }
    }
    if total > i64::MAX as usize {
        return Err(-22);
    }
    Ok(total)
}

/// Writes all iovecs to a host sink. The first pass reads every source range
/// before the sink sees a byte. The second pass uses 64 KiB pieces; a read or
/// sink failure after earlier output returns that short count, as Linux does.
pub fn writev<M: ChildMemory>(
    memory: &mut M,
    iovecs: &[Iovec],
    scratch: &mut [u8; COPY_PIECE],
    mut sink: impl FnMut(&[u8]) -> Result<usize, i64>,
) -> Result<u64, i64> {
    iovec_length_checked(iovecs)?;
    for iovec in iovecs {
        let mut done = 0;
        while done < iovec.bytes {
            let piece = (iovec.bytes - done).min(COPY_PIECE);
            let at = iovec.address.checked_add(done as u64).ok_or(-14)?;
            memory.read(at, &mut scratch[..piece])?;
            done += piece;
        }
    }

    let mut total = 0_u64;
    for iovec in iovecs {
        let mut done = 0;
        while done < iovec.bytes {
            let piece = (iovec.bytes - done).min(COPY_PIECE);
            let at = iovec.address.checked_add(done as u64).ok_or(-14)?;
            if let Err(error) = memory.read(at, &mut scratch[..piece]) {
                if total == 0 {
                    return Err(error);
                }
                return Ok(total);
            }
            match sink(&scratch[..piece]) {
                Ok(count) if count <= piece => {
                    total += count as u64;
                    if count != piece {
                        return Ok(total);
                    }
                }
                Ok(_) => return Err(-5),
                Err(error) if total == 0 => return Err(error),
                Err(_) => return Ok(total),
            }
            done += piece;
        }
    }
    Ok(total)
}

/// Reads into all iovecs only after every destination passes its write check.
/// Host reads and child writes use 64 KiB pieces. An error before progress is
/// returned; after progress it produces the actual short count, as Linux does.
pub fn readv<M: ChildMemory>(
    memory: &mut M,
    iovecs: &[Iovec],
    scratch: &mut [u8; COPY_PIECE],
    mut source: impl FnMut(&mut [u8]) -> Result<usize, i64>,
) -> Result<u64, i64> {
    iovec_length_checked(iovecs)?;
    for iovec in iovecs {
        if iovec.bytes != 0 {
            memory.check_write(iovec.address, iovec.bytes)?;
        }
    }

    let mut total = 0_u64;
    for iovec in iovecs {
        let mut done = 0;
        while done < iovec.bytes {
            let piece = (iovec.bytes - done).min(COPY_PIECE);
            let count = match source(&mut scratch[..piece]) {
                Ok(count) if count <= piece => count,
                Ok(_) => return Err(-5),
                Err(error) if total == 0 => return Err(error),
                Err(_) => return Ok(total),
            };
            if count != 0 {
                let at = iovec.address.checked_add(done as u64).ok_or(-14)?;
                if let Err(error) = memory.write(at, &scratch[..count]) {
                    if total == 0 {
                        return Err(error);
                    }
                    return Ok(total);
                }
                total += count as u64;
            }
            if count != piece {
                return Ok(total);
            }
            done += piece;
        }
    }
    Ok(total)
}

/// Reads the requested part of the immutable snapshot. The count is known
/// and the whole destination is checked before any child byte is written.
/// If an unexpected later copy fails, earlier pieces are a short read.
pub fn snapshot_read<M: ChildMemory>(
    memory: &mut M,
    address: u64,
    requested: u64,
    offset: u64,
    source: &[u8],
) -> Result<u64, i64> {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let available = source.len().saturating_sub(start);
    let count = available.min(requested as usize);
    if count == 0 {
        return Ok(0);
    }
    memory.check_write(address, count)?;
    let bytes = &source[start..start + count];
    let mut done = 0;
    while done < count {
        let piece = (count - done).min(COPY_PIECE);
        let at = address.checked_add(done as u64).ok_or(-14)?;
        if let Err(error) = memory.write(at, &bytes[done..done + piece]) {
            if done == 0 {
                return Err(error);
            }
            return Ok(done as u64);
        }
        done += piece;
    }
    Ok(done as u64)
}

pub fn signal_mask<M: ChildMemory>(
    memory: &mut M,
    current: u64,
    how: u64,
    set_address: u64,
    old_address: u64,
) -> Result<(u64, u64), i64> {
    if old_address != 0 {
        memory.check_write(old_address, 8)?;
    }
    let mut set = 0_u64;
    if set_address != 0 {
        let mut bytes = [0_u8; 8];
        read_child(memory, set_address, &mut bytes)?;
        set = u64::from_le_bytes(bytes);
    }
    let next = match how {
        0 => current | set,
        1 => current & !set,
        2 => set,
        _ => return Err(-22),
    };
    if old_address != 0 {
        memory.write(old_address, &current.to_le_bytes())?;
    }
    Ok((0, next))
}

pub fn utsname() -> [u8; UTSNAME_BYTES] {
    let fields: [&[u8]; 6] = [
        b"Linux",
        b"absd",
        b"0.0.0-absd",
        b"ABSD Linux L2 development personality",
        b"x86_64",
        b"",
    ];
    let mut record = [0_u8; UTSNAME_BYTES];
    for (index, value) in fields.into_iter().enumerate() {
        record[index * 65..index * 65 + value.len()].copy_from_slice(value);
    }
    record
}

#[cfg(test)]
mod tests {
    use super::{
        Iovec, Kind, Permissions, Region, ServiceState, decode_iovec, protection_request,
        root_getcwd, seek,
    };
    use crate::Error;

    #[test]
    fn protection_checks_the_complete_rounded_declared_span() {
        let base = 0x518000;
        let boundary = base + 4096;
        let regions = [
            Region {
                start: base,
                end: boundary,
                kind: Kind::Image,
                permissions: Permissions::READ_WRITE,
                ..Region::EMPTY
            },
            Region {
                start: boundary,
                end: boundary + 4096,
                kind: Kind::Image,
                permissions: Permissions::READ_EXECUTE,
                ..Region::EMPTY
            },
        ];
        let read = protection_request(&regions, base, 4097, 1)
            .unwrap()
            .unwrap();
        assert_eq!(read.pages, 2);
        assert_eq!(read.protection(), Some(Permissions::READ));
        assert_eq!(protection_request(&regions, base, 4097, 3), Err(-13));
        assert_eq!(protection_request(&regions, base, 4097, 5), Err(-13));
        assert_eq!(protection_request(&regions, base, 1, 7), Err(-13));
        assert_eq!(protection_request(&regions, base, 1, 8), Err(-22));
        assert_eq!(protection_request(&regions, base + 1, 1, 0), Err(-22));
        assert_eq!(protection_request(&regions, base, 8193, 0), Err(-12));
        assert_eq!(protection_request(&regions, base, u64::MAX, 0), Err(-12));
        assert_eq!(protection_request(&regions, base, 0, 0), Ok(None));
        let none = protection_request(&regions, boundary, 4096, 0)
            .unwrap()
            .unwrap();
        assert_eq!(none.protection(), Some(Permissions::NONE));
        let exec = protection_request(&regions, boundary, 4096, 5)
            .unwrap()
            .unwrap();
        assert_eq!(exec.protection(), Some(Permissions::READ_EXECUTE));
        let write = protection_request(&regions, base, 4096, 3)
            .unwrap()
            .unwrap();
        assert_eq!(write.protection(), Some(Permissions::READ_WRITE));
    }

    #[test]
    fn service_state_replays_only_uncommitted_results() {
        let mut state = ServiceState::new();
        let mut calls = 0;
        for _ in 0..2 {
            assert_eq!(
                state.result(5, || {
                    calls += 1;
                    Ok(42)
                }),
                Ok(42)
            );
        }
        assert_eq!(calls, 1);

        let mut after_reply = 0;
        assert_eq!(
            state.commit_reply(5, || Err(Error::Fault), || after_reply += 1),
            Err(Error::Fault)
        );
        assert_eq!(after_reply, 0);
        assert_eq!(
            state.result(5, || {
                calls += 1;
                Ok(42)
            }),
            Ok(42)
        );
        assert_eq!(calls, 1);

        assert_eq!(
            state.commit_reply(5, || Ok(()), || after_reply += 1),
            Ok(())
        );
        assert_eq!(after_reply, 1);
        assert_eq!(
            state.result(6, || {
                calls += 1;
                Ok(7)
            }),
            Ok(7)
        );
        assert_eq!(calls, 2);
    }

    #[test]
    fn root_getcwd_writes_the_nul_terminated_virtual_root() {
        let mut output = [0xaa; 2];
        assert_eq!(root_getcwd(2, &mut output), Ok(2));
        assert_eq!(&output, b"/\0");
    }

    #[test]
    fn root_getcwd_rejects_a_short_buffer_without_writing() {
        for size in [0, 1] {
            let mut output = [0xaa; 2];
            assert_eq!(root_getcwd(size, &mut output), Err(-34));
            assert_eq!(output, [0xaa; 2]);
        }
    }

    #[test]
    fn seek_supports_the_snapshot_offsets_and_rejects_negative_results() {
        assert_eq!(seek(67, -23, 1, 67), Ok(44));
        assert_eq!(seek(0, 44, 0, 67), Ok(44));
        assert_eq!(seek(0, -23, 2, 67), Ok(44));
        assert_eq!(seek(0, -1, 0, 67), Err(-22));
        assert_eq!(seek(0, 0, u64::MAX, 67), Err(-22));
    }

    #[test]
    fn seek_rejects_results_beyond_the_linux_signed_offset() {
        assert_eq!(seek(i64::MAX as u64, 1, 1, 67), Err(-75));
    }

    #[test]
    fn iovec_decoding_uses_the_linux_base_length_layout() {
        let mut record = [0_u8; 16];
        record[..8].copy_from_slice(&0x1234_5678_9abc_def0_u64.to_le_bytes());
        record[8..].copy_from_slice(&67_u64.to_le_bytes());
        assert_eq!(
            decode_iovec(&record),
            Ok(Iovec {
                address: 0x1234_5678_9abc_def0,
                bytes: 67,
            })
        );
        assert_eq!(decode_iovec(&record[..15]), Err(-22));
    }
}

#[cfg(test)]
mod bulk_tests {
    use super::{
        COPY_PIECE, ChildMemory, Iovec, UTSNAME_BYTES, decode_iovecs, linux_reply, readv,
        signal_mask, snapshot_read, utsname, write_child, writev,
    };
    use crate::linux_file::{
        NAME, READONLY_LARGEFILE, WRITABLE_CAPACITY, WRITABLE_FD, WRITABLE_NAME,
        WRITABLE_READWRITE_LARGEFILE, WritableFile, open,
    };
    use absd_abi::foreign::{CONVENTION_X64_SYSCALL_SYSV, ForeignRequestV3, REQUEST_KIND_TRAP};
    use std::vec;
    use std::vec::Vec;

    struct FakeMemory {
        bytes: Vec<u8>,
        writable: usize,
        reads: Vec<usize>,
        writes: Vec<(u64, Vec<u8>)>,
        checks: Vec<usize>,
        fail_write_call: Option<usize>,
    }

    impl FakeMemory {
        fn new(bytes: usize) -> Self {
            Self {
                bytes: (0..bytes).map(|index| index as u8).collect(),
                writable: bytes,
                reads: Vec::new(),
                writes: Vec::new(),
                checks: Vec::new(),
                fail_write_call: None,
            }
        }
    }

    impl ChildMemory for FakeMemory {
        fn read(&mut self, address: u64, output: &mut [u8]) -> Result<(), i64> {
            self.reads.push(output.len());
            let start = usize::try_from(address).map_err(|_| -14)?;
            let end = start.checked_add(output.len()).ok_or(-14)?;
            let source = self.bytes.get(start..end).ok_or(-14)?;
            output.copy_from_slice(source);
            Ok(())
        }

        fn check_write(&mut self, address: u64, bytes: usize) -> Result<(), i64> {
            self.checks.push(bytes);
            let start = usize::try_from(address).map_err(|_| -14)?;
            let end = start.checked_add(bytes).ok_or(-14)?;
            if end > self.writable {
                return Err(-14);
            }
            Ok(())
        }

        fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), i64> {
            if self.fail_write_call == Some(self.writes.len() + 1) {
                return Err(-14);
            }
            let start = usize::try_from(address).map_err(|_| -14)?;
            let end = start.checked_add(bytes.len()).ok_or(-14)?;
            self.bytes
                .get_mut(start..end)
                .ok_or(-14)?
                .copy_from_slice(bytes);
            self.writes.push((address, bytes.to_vec()));
            Ok(())
        }
    }

    #[test]
    fn iovec_table_decode_enforces_count_and_zero_length_rules() {
        let mut memory = FakeMemory::new(16);
        memory.bytes[8..16].copy_from_slice(&4_u64.to_le_bytes());
        let mut table = [0_u8; 256];
        let mut iovecs = [Iovec::EMPTY; 16];
        assert_eq!(
            decode_iovecs(&mut memory, 0, 1, &mut table, &mut iovecs),
            Ok(1)
        );
        assert_eq!(iovecs[0].bytes, 4);
        assert_eq!(
            decode_iovecs(&mut memory, u64::MAX, 17, &mut table, &mut iovecs),
            Err(-22)
        );
        assert_eq!(
            decode_iovecs(&mut memory, u64::MAX, 0, &mut table, &mut iovecs),
            Ok(0)
        );
    }

    #[test]
    fn zero_length_writev_does_not_touch_its_source_or_host() {
        let mut memory = FakeMemory::new(0);
        let iovecs = [Iovec {
            address: u64::MAX,
            bytes: 0,
        }];
        let mut scratch = [0_u8; COPY_PIECE];
        let mut calls = 0;
        assert_eq!(
            writev(&mut memory, &iovecs, &mut scratch, |bytes| {
                calls += 1;
                Ok(bytes.len())
            }),
            Ok(0)
        );
        assert_eq!(calls, 0);
        assert!(memory.reads.is_empty());
    }

    #[test]
    fn writev_validates_every_iovec_before_any_host_output() {
        let mut memory = FakeMemory::new(32);
        let iovecs = [
            Iovec {
                address: 0,
                bytes: 4,
            },
            Iovec {
                address: 31,
                bytes: 2,
            },
        ];
        let mut scratch = [0_u8; COPY_PIECE];
        let mut output = Vec::new();
        assert_eq!(
            writev(&mut memory, &iovecs, &mut scratch, |bytes| {
                output.extend_from_slice(bytes);
                Ok(bytes.len())
            }),
            Err(-14)
        );
        assert!(output.is_empty());
    }

    #[test]
    fn writev_rejects_total_and_address_overflow_before_reading() {
        let mut memory = FakeMemory::new(32);
        let mut scratch = [0_u8; COPY_PIECE];
        let overflowing = [
            Iovec {
                address: 0,
                bytes: usize::MAX,
            },
            Iovec {
                address: 0,
                bytes: 1,
            },
        ];
        assert_eq!(
            writev(&mut memory, &overflowing, &mut scratch, |bytes| Ok(
                bytes.len()
            )),
            Err(-22)
        );
        let bad_address = [Iovec {
            address: u64::MAX - 7,
            bytes: 8,
        }];
        assert_eq!(
            writev(&mut memory, &bad_address, &mut scratch, |bytes| Ok(
                bytes.len()
            )),
            Err(-14)
        );
        assert!(memory.reads.is_empty());
    }

    #[test]
    fn writev_uses_exact_64_kib_pieces_and_reports_a_later_error_as_short() {
        assert_eq!(COPY_PIECE, 64 * 1024);
        let mut memory = FakeMemory::new(COPY_PIECE + 1);
        let iovecs = [Iovec {
            address: 0,
            bytes: COPY_PIECE + 1,
        }];
        let mut scratch = [0_u8; COPY_PIECE];
        let mut host_pieces = Vec::new();
        let result = writev(&mut memory, &iovecs, &mut scratch, |bytes| {
            host_pieces.push(bytes.len());
            if host_pieces.len() == 1 {
                Ok(bytes.len())
            } else {
                Err(-5)
            }
        });
        assert_eq!(result, Ok(COPY_PIECE as u64));
        assert_eq!(host_pieces, [COPY_PIECE, 1]);
        assert_eq!(memory.reads, [COPY_PIECE, 1, COPY_PIECE, 1]);
    }

    #[test]
    fn writev_returns_the_actual_short_host_count() {
        let mut memory = FakeMemory::new(10);
        let iovecs = [Iovec {
            address: 0,
            bytes: 10,
        }];
        let mut scratch = [0_u8; COPY_PIECE];
        assert_eq!(writev(&mut memory, &iovecs, &mut scratch, |_| Ok(5)), Ok(5));
        let mut memory = FakeMemory::new(10);
        assert_eq!(
            writev(&mut memory, &iovecs, &mut scratch, |_| Err(-5)),
            Err(-5)
        );
    }

    #[test]
    fn readv_validates_every_destination_before_any_host_read_or_child_write() {
        let mut memory = FakeMemory::new(32);
        memory.writable = 31;
        let before = memory.bytes.clone();
        let iovecs = [
            Iovec {
                address: 0,
                bytes: 4,
            },
            Iovec {
                address: 30,
                bytes: 2,
            },
        ];
        let mut scratch = [0_u8; COPY_PIECE];
        let mut host_calls = 0;
        assert_eq!(
            readv(&mut memory, &iovecs, &mut scratch, |output| {
                host_calls += 1;
                Ok(output.len())
            }),
            Err(-14)
        );
        assert_eq!(memory.checks, [4, 2]);
        assert_eq!(host_calls, 0);
        assert!(memory.writes.is_empty());
        assert_eq!(memory.bytes, before);
    }

    #[test]
    fn readv_rejects_count_overflow_and_bad_addresses_before_validation() {
        let mut memory = FakeMemory::new(32);
        let mut scratch = [0_u8; COPY_PIECE];
        let mut host_calls = 0;
        let overflowing = [
            Iovec {
                address: 0,
                bytes: usize::MAX,
            },
            Iovec {
                address: 0,
                bytes: 1,
            },
        ];
        assert_eq!(
            readv(&mut memory, &overflowing, &mut scratch, |output| {
                host_calls += 1;
                Ok(output.len())
            }),
            Err(-22)
        );
        let bad_address = [Iovec {
            address: u64::MAX - 7,
            bytes: 8,
        }];
        assert_eq!(
            readv(&mut memory, &bad_address, &mut scratch, |output| {
                host_calls += 1;
                Ok(output.len())
            }),
            Err(-14)
        );
        let empty = [Iovec {
            address: u64::MAX,
            bytes: 0,
        }];
        assert_eq!(
            readv(&mut memory, &empty, &mut scratch, |output| {
                host_calls += 1;
                Ok(output.len())
            }),
            Ok(0)
        );
        assert!(memory.checks.is_empty());
        assert!(memory.writes.is_empty());
        assert_eq!(host_calls, 0);
    }

    #[test]
    fn readv_preserves_iovec_boundaries_and_returns_a_short_host_count() {
        let mut memory = FakeMemory::new(8);
        memory.bytes.fill(0xcc);
        let iovecs = [
            Iovec {
                address: 0,
                bytes: 2,
            },
            Iovec {
                address: 4,
                bytes: 3,
            },
            Iovec {
                address: 7,
                bytes: 1,
            },
        ];
        let mut scratch = [0_u8; COPY_PIECE];
        let source = b"abcd";
        let mut offset = 0;
        let mut host_calls = 0;
        assert_eq!(
            readv(&mut memory, &iovecs, &mut scratch, |output| {
                host_calls += 1;
                let count = output.len().min(source.len() - offset);
                output[..count].copy_from_slice(&source[offset..offset + count]);
                offset += count;
                Ok(count)
            }),
            Ok(4)
        );
        assert_eq!(host_calls, 2);
        assert_eq!(memory.checks, [2, 3, 1]);
        assert_eq!(&memory.bytes[..2], b"ab");
        assert_eq!(&memory.bytes[4..6], b"cd");
        assert_eq!(memory.bytes[6], 0xcc);
        assert_eq!(memory.bytes[7], 0xcc);
        assert_eq!(
            memory
                .writes
                .iter()
                .map(|(address, bytes)| (*address, bytes.as_slice()))
                .collect::<Vec<_>>(),
            [(0, b"ab".as_slice()), (4, b"cd".as_slice())]
        );
    }

    #[test]
    fn readv_returns_an_error_before_progress_and_a_short_count_afterwards() {
        let iovecs = [
            Iovec {
                address: 0,
                bytes: 2,
            },
            Iovec {
                address: 2,
                bytes: 2,
            },
        ];
        let mut scratch = [0_u8; COPY_PIECE];
        let mut memory = FakeMemory::new(4);
        assert_eq!(
            readv(&mut memory, &iovecs, &mut scratch, |_| Err(-5)),
            Err(-5)
        );
        assert!(memory.writes.is_empty());

        let mut memory = FakeMemory::new(4);
        assert_eq!(
            readv(&mut memory, &iovecs, &mut scratch, |output| Ok(output
                .len()
                + 1)),
            Err(-5)
        );
        assert!(memory.writes.is_empty());

        let mut memory = FakeMemory::new(4);
        let mut host_calls = 0;
        assert_eq!(
            readv(&mut memory, &iovecs, &mut scratch, |output| {
                host_calls += 1;
                if host_calls == 1 {
                    output.fill(0x5a);
                    Ok(output.len())
                } else {
                    Err(-5)
                }
            }),
            Ok(2)
        );
        assert_eq!(memory.writes.len(), 1);
        assert_eq!(memory.writes[0].1, [0x5a, 0x5a]);
    }

    #[test]
    fn readv_uses_exact_64_kib_pieces_and_reports_a_later_copy_error_as_short() {
        let mut memory = FakeMemory::new(COPY_PIECE + 1);
        memory.fail_write_call = Some(2);
        let iovecs = [Iovec {
            address: 0,
            bytes: COPY_PIECE + 1,
        }];
        let mut scratch = [0_u8; COPY_PIECE];
        let source = vec![0x5a; COPY_PIECE + 1];
        let mut offset = 0;
        let mut host_pieces = Vec::new();
        assert_eq!(
            readv(&mut memory, &iovecs, &mut scratch, |output| {
                host_pieces.push(output.len());
                output.copy_from_slice(&source[offset..offset + output.len()]);
                offset += output.len();
                Ok(output.len())
            }),
            Ok(COPY_PIECE as u64)
        );
        assert_eq!(host_pieces, [COPY_PIECE, 1]);
        assert_eq!(memory.checks, [COPY_PIECE + 1]);
        assert_eq!(memory.writes.len(), 1);
        assert_eq!(memory.writes[0].1, source[..COPY_PIECE]);
    }

    #[test]
    fn writable_host_file_open_requires_its_own_name_and_rdwr_flags() {
        assert_eq!(
            open(WRITABLE_NAME, WRITABLE_READWRITE_LARGEFILE),
            Ok(WRITABLE_FD)
        );
        assert_eq!(open(WRITABLE_NAME, READONLY_LARGEFILE), Err(-22));
        assert_eq!(open(NAME, WRITABLE_READWRITE_LARGEFILE), Err(-22));
    }

    #[test]
    fn writable_host_file_preserves_offsets_gaps_and_eof() {
        let mut file = WritableFile::new();
        assert!(file.is_empty());
        assert_eq!(file.write(2, b"ab"), Ok(2));
        assert!(!file.is_empty());
        assert_eq!(file.len(), 4);
        assert_eq!(file.bytes(), b"\0\0ab");
        assert_eq!(file.write(1, b"Z"), Ok(1));
        assert_eq!(file.bytes(), b"\0Zab");
        let mut output = [0xcc; 6];
        assert_eq!(file.read(0, &mut output), 4);
        assert_eq!(output, [0, b'Z', b'a', b'b', 0xcc, 0xcc]);
        assert_eq!(file.read(4, &mut output), 0);
    }

    #[test]
    fn writable_host_file_writev_validates_first_and_returns_capacity_short_counts() {
        let mut file = WritableFile::new();
        let mut memory = FakeMemory::new(32);
        let invalid = [
            Iovec {
                address: 0,
                bytes: 4,
            },
            Iovec {
                address: 31,
                bytes: 2,
            },
        ];
        let mut scratch = [0_u8; COPY_PIECE];
        assert_eq!(
            writev(&mut memory, &invalid, &mut scratch, |bytes| {
                file.write(0, bytes)
            }),
            Err(-14)
        );
        assert_eq!(file.len(), 0);

        let mut memory = FakeMemory::new(COPY_PIECE + 1);
        let source = [Iovec {
            address: 0,
            bytes: COPY_PIECE + 1,
        }];
        let mut offset = 0;
        assert_eq!(
            writev(&mut memory, &source, &mut scratch, |bytes| {
                let count = file.write(offset, bytes)?;
                offset += count;
                Ok(count)
            }),
            Ok(WRITABLE_CAPACITY as u64)
        );
        assert_eq!(file.len(), WRITABLE_CAPACITY);
        assert_eq!(file.bytes(), &memory.bytes[..WRITABLE_CAPACITY]);

        let mut memory = FakeMemory::new(1);
        let source = [Iovec {
            address: 0,
            bytes: 1,
        }];
        assert_eq!(
            writev(&mut memory, &source, &mut scratch, |bytes| {
                file.write(offset, bytes)
            }),
            Err(-28)
        );
        assert_eq!(file.len(), WRITABLE_CAPACITY);
    }

    #[test]
    fn snapshot_read_prevalidates_the_whole_destination_before_writing() {
        let source = vec![0x5a; COPY_PIECE + 1];
        let mut memory = FakeMemory::new(COPY_PIECE + 1);
        memory.writable = COPY_PIECE;
        assert_eq!(
            snapshot_read(&mut memory, 0, source.len() as u64, 0, &source),
            Err(-14)
        );
        assert_eq!(memory.checks, [COPY_PIECE + 1]);
        assert!(memory.writes.is_empty());
    }

    #[test]
    fn snapshot_read_splits_large_results_and_returns_short_after_progress() {
        let source = vec![0x5a; COPY_PIECE + 1];
        let mut memory = FakeMemory::new(COPY_PIECE + 1);
        assert_eq!(
            snapshot_read(&mut memory, 0, source.len() as u64, 0, &source),
            Ok(source.len() as u64)
        );
        assert_eq!(
            memory
                .writes
                .iter()
                .map(|(_, bytes)| bytes.len())
                .collect::<Vec<_>>(),
            [COPY_PIECE, 1]
        );
        assert_eq!(memory.bytes, source);

        let mut memory = FakeMemory::new(COPY_PIECE + 1);
        memory.fail_write_call = Some(2);
        assert_eq!(
            snapshot_read(&mut memory, 0, source.len() as u64, 0, &source),
            Ok(COPY_PIECE as u64)
        );
        assert_eq!(memory.writes.len(), 1);

        let mut memory = FakeMemory::new(COPY_PIECE + 1);
        memory.fail_write_call = Some(1);
        assert_eq!(
            snapshot_read(&mut memory, 0, source.len() as u64, 0, &source),
            Err(-14)
        );
        assert!(memory.writes.is_empty());
    }

    #[test]
    fn fixed_child_writes_validate_before_the_single_copy() {
        let mut memory = FakeMemory::new(4);
        memory.writable = 3;
        assert_eq!(write_child(&mut memory, 0, b"abcd"), Err(-14));
        assert!(memory.writes.is_empty());
    }

    #[test]
    fn signal_mask_validates_output_and_how_before_writing_old_state() {
        let mut memory = FakeMemory::new(32);
        memory.bytes[16..24].copy_from_slice(&0x22_u64.to_le_bytes());
        assert_eq!(signal_mask(&mut memory, 0x11, 2, 16, 8), Ok((0, 0x22)));
        assert_eq!(&memory.bytes[8..16], &0x11_u64.to_le_bytes());

        memory.bytes[8..16].copy_from_slice(&0x77_u64.to_le_bytes());
        let before = memory.bytes.clone();
        assert_eq!(signal_mask(&mut memory, 0x11, 99, 0, 8), Err(-22));
        assert_eq!(memory.bytes, before);
        memory.writable = 0;
        assert_eq!(signal_mask(&mut memory, 0x11, 2, 0, 8), Err(-14));
        assert_eq!(memory.bytes, before);
    }

    #[test]
    fn utsname_is_six_exact_65_byte_fields() {
        let record = utsname();
        assert_eq!(record.len(), UTSNAME_BYTES);
        assert_eq!(UTSNAME_BYTES, 390);
        let fields = [
            b"Linux".as_slice(),
            b"absd".as_slice(),
            b"0.0.0-absd".as_slice(),
            b"ABSD Linux L2 development personality".as_slice(),
            b"x86_64".as_slice(),
            b"".as_slice(),
        ];
        for (index, expected) in fields.into_iter().enumerate() {
            let field = &record[index * 65..(index + 1) * 65];
            assert_eq!(&field[..expected.len()], expected);
            assert!(field[expected.len()..].iter().all(|byte| *byte == 0));
        }
        assert_eq!(&record[260..267], b"x86_64\0");
    }

    #[test]
    fn linux_v3_reply_matches_request_identity_and_has_no_payload() {
        let request = ForeignRequestV3 {
            convention: CONVENTION_X64_SYSCALL_SYSV,
            tag: 0x1234_5678,
            pid: 7,
            incarnation: 9,
            request_id: 11,
            kind: REQUEST_KIND_TRAP,
            thread: 0,
            trap_pc: 0x1000,
            next_pc: 0x1002,
            number: 1,
            args: [0; 6],
        };
        let reply = linux_reply(&request, 42);
        assert_eq!(reply.request_id, 11);
        assert_eq!(reply.incarnation, 9);
        assert_eq!(reply.tag, 0x1234_5678);
        assert_eq!((reply.destination, reply.payload_len), (0, 0));
    }
}
