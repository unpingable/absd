//! A userspace FreeBSD/amd64 personality: starts a static FreeBSD
//! executable as a supervised low-base declared child and answers its
//! system calls over foreign wire version 3.
//!
//! The ABSD kernel knows none of this. It forwards every `SYSCALL` the child
//! makes and applies the reply; the numbers, the errno values, the carry
//! flag as the error signal and the entry convention are all here. What the
//! outside world looks like to the child (its files, its console) is the
//! embedding program's [`Host`].
//!
//! One thread, no signals, no `fork` or `exec`, anonymous memory only.
//! Descriptors index a table of the host's files (no `dup`: one offset per
//! descriptor). Bytes move between the child and the supervisor's buffer by
//! supervised copy (`foreign::copy_to_child`, `copy_from_child`), at most
//! the buffer's size per piece; the reply carries registers only.

use crate::elf_image;
use crate::freebsd_elf::Image;
use crate::freebsd_stack::{self, Stack};
use crate::{Child, Error, Outcome, declared, foreign, time, timeout_before};
use absd_abi::declared_image::{
    Begin, Kind, Mutation, Permissions, REGION_MUTATION_BACK, REGION_MUTATION_RELEASE, Region,
    SUPERVISION_CAPABILITY, SUPERVISION_RIGHTS, VERSION_LOW_BASE,
};
use absd_abi::foreign::{
    CONVENTION_X64_SYSCALL_SYSV, ForeignReplyV3, ForeignRequestV3, ForeignSelector,
    REPLY_SET_CARRY, REPLY_SET_RESULT0,
};

/// "FBSD": the tag this personality admits its children under. The kernel
/// only compares it.
pub const TAG: u32 = 0x4642_5344;
const PAGE: u64 = 4096;
/// Descriptors a child may hold, 0, 1 and 2 included.
pub const MAX_FILES: usize = 64;
/// PATH_MAX, terminating NUL included.
const MAX_PATH: usize = 1024;

pub const ENOENT: u64 = 2;
pub const EIO: u64 = 5;
pub const EBADF: u64 = 9;
pub const ENOMEM: u64 = 12;
pub const EACCES: u64 = 13;
pub const EFAULT: u64 = 14;
pub const EEXIST: u64 = 17;
pub const ENOTDIR: u64 = 20;
pub const EINVAL: u64 = 22;
pub const EMFILE: u64 = 24;
pub const ENOTTY: u64 = 25;
pub const EFBIG: u64 = 27;
pub const ESPIPE: u64 = 29;
pub const ETIMEDOUT: u64 = 60;
pub const ENAMETOOLONG: u64 = 63;
pub const ENOSYS: u64 = 78;

const O_ACCMODE: u64 = 3;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_APPEND: u64 = 0x8;
const O_CREAT: u64 = 0x200;
const O_TRUNC: u64 = 0x400;
const O_EXCL: u64 = 0x800;
const O_DIRECTORY: u64 = 0x2_0000;
const AT_FDCWD: i32 = -100;

/// How the child asked to open a file, decoded from FreeBSD `open` flags.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub truncate: bool,
    pub exclusive: bool,
}

/// A file the host opened for the child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostFile {
    /// The host's own name for it; the personality only passes it back.
    pub id: u64,
    /// A stream (the console) has no offset, no size and cannot seek.
    pub stream: bool,
}

/// What the embedding program lets the child see. Errors are FreeBSD
/// errno values.
pub trait Host {
    /// The files behind descriptors 0, 1 and 2 when the child starts.
    fn standard(&mut self, fd: u64) -> Option<HostFile>;
    /// Opens `path` (without its NUL) for the child.
    fn open(&mut self, path: &[u8], flags: OpenFlags) -> Result<HostFile, u64>;
    /// Reads at `offset` (ignored for a stream) into `out`: the bytes read,
    /// 0 at the end of the file.
    fn read(&mut self, file: u64, offset: u64, out: &mut [u8]) -> Result<usize, u64>;
    /// Writes at `offset` (ignored for a stream): the bytes taken.
    fn write(&mut self, file: u64, offset: u64, bytes: &[u8]) -> Result<usize, u64>;
    /// The file's size now; a stream's is 0.
    fn size(&mut self, file: u64) -> u64;
    /// The child closed its last descriptor for `file`.
    fn close(&mut self, file: u64);
}

/// One descriptor: which host file, how it was opened, and its offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Descriptor {
    file: HostFile,
    read: bool,
    write: bool,
    append: bool,
    position: u64,
}

/// Where the child's memory goes. All of it is in the low region.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    /// One page for the entry instructions, outside the image.
    pub trampoline: u64,
    /// Anonymous memory handed out by `mmap`, never reused.
    pub arena: (u64, u64),
    pub stack: Stack,
    pub frame_budget: u64,
    /// Ticks to wait for the child to end after its exit verdict.
    pub end_ticks: u64,
    pub max_requests: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpawnError {
    Stack,
    Begin,
    Load,
    Commit,
}

impl SpawnError {
    pub fn word(self) -> &'static str {
        match self {
            Self::Stack => "stack",
            Self::Begin => "begin",
            Self::Load => "load",
            Self::Commit => "commit",
        }
    }
}

fn plain(start: u64, end: u64, initial_start: u64, permissions: Permissions, kind: Kind) -> Region {
    Region {
        start,
        end,
        initial_start,
        permissions,
        kind,
        content_address: 0,
        content_bytes: 0,
    }
}

/// The child's declared regions: the trampoline, the image's loads, the
/// arena (unbacked until the child maps memory), the stack guard and the
/// stack. Returns them with the arena's index.
fn regions(image: &Image, config: &Config) -> ([Region; 8], usize, u64) {
    let mut all = [Region::EMPTY; 8];
    let mut entry = plain(
        config.trampoline,
        config.trampoline + PAGE,
        config.trampoline,
        Permissions::READ_EXECUTE,
        Kind::Image,
    );
    entry.content_address = config.trampoline;
    entry.content_bytes = freebsd_stack::TRAMPOLINE_BYTES as u64;
    all[0] = entry;
    let loads = image.regions();
    all[1..1 + loads.len()].copy_from_slice(loads);
    let arena = 1 + loads.len();
    all[arena] = plain(
        config.arena.0,
        config.arena.1,
        config.arena.1,
        Permissions::READ_WRITE,
        Kind::Anonymous,
    );
    let stack_start = config.stack.top - config.stack.bytes;
    all[arena + 1] = plain(
        stack_start - PAGE,
        stack_start,
        stack_start,
        Permissions::NONE,
        Kind::Guard,
    );
    let mut stack = plain(
        stack_start,
        config.stack.top,
        stack_start,
        Permissions::READ_WRITE,
        Kind::Stack,
    );
    stack.content_address = config.stack.top - PAGE;
    stack.content_bytes = PAGE;
    all[arena + 2] = stack;
    (all, arena + 3, arena as u64)
}

/// A started child and what its supervisor needs to answer it.
#[derive(Clone, Copy, Debug)]
pub struct Process {
    pub child: Child,
    arena_region: u64,
}

/// Starts `file` (already parsed as `image`) as a supervised child.
pub fn spawn(
    file: &[u8],
    image: &Image,
    args: &[&[u8]],
    environment: &[&[u8]],
    canary: &[u8; 16],
    config: &Config,
) -> Result<Process, SpawnError> {
    let (descriptors, count, arena_region) = regions(image, config);
    let code = freebsd_stack::trampoline(image.entry);
    let mut page = [0_u8; 4096];
    let stack_pointer =
        freebsd_stack::encode(image, args, environment, canary, config.stack, &mut page)
            .map_err(|_| SpawnError::Stack)?;
    let token = declared::begin(
        &Begin {
            version: VERSION_LOW_BASE,
            region_count: count as u64,
            entry: config.trampoline,
            stack_pointer,
            initial_thread_pointer: 0,
            frame_budget: config.frame_budget,
            supervision: SUPERVISION_CAPABILITY | SUPERVISION_RIGHTS,
            foreign_wire_version: ForeignSelector::v3(CONVENTION_X64_SYSCALL_SYSV as u8, TAG),
        },
        &descriptors[..count],
    )
    .map_err(|_| SpawnError::Begin)?;
    elf_image::load_bytes(token, 0, &code).map_err(|_| SpawnError::Load)?;
    elf_image::load_sources(token, image.sources(), file, 1).map_err(|_| SpawnError::Load)?;
    elf_image::load_bytes(token, arena_region + 2, &page).map_err(|_| SpawnError::Load)?;
    let child = declared::commit(token).map_err(|_| SpawnError::Commit)?;
    Ok(Process {
        child,
        arena_region,
    })
}

/// What the supervisor answers: a value or a FreeBSD errno. Anything the
/// call writes into the child is already there.
type Answer = Result<u64, u64>;

/// The BSD result convention as a reply: carry clear and the value, or
/// carry set and the errno. RDX is left as the child had it.
pub fn reply_for(request: &ForeignRequestV3, result: Answer) -> ForeignReplyV3 {
    let mut reply = ForeignReplyV3::resume(request, 0);
    reply.set = REPLY_SET_RESULT0 | REPLY_SET_CARRY;
    match result {
        Ok(value) => reply.result0 = value,
        Err(errno) => {
            reply.result0 = errno;
            reply.carry = 1;
        }
    }
    reply
}

/// The largest file offset, `OFF_MAX`: `off_t` is signed.
const OFF_MAX: u64 = i64::MAX as u64;

/// A positional offset from the child: `off_t`, so a value above `OFF_MAX`
/// is a negative offset and refused.
fn positional(offset: u64) -> Result<u64, u64> {
    if offset > OFF_MAX {
        Err(EINVAL)
    } else {
        Ok(offset)
    }
}

/// How many bytes the next piece of a transfer at `position` may move:
/// what is left, at most `buffer` bytes, and never past `OFF_MAX`, so the
/// position cannot overflow. Zero means no more can move.
fn piece(position: u64, remaining: u64, buffer: usize) -> usize {
    remaining
        .min(buffer as u64)
        .min(OFF_MAX.saturating_sub(position)) as usize
}

/// FreeBSD `open` flags as the host sees them, and whether to append; an
/// errno for a combination no file here can satisfy.
fn open_flags(flags: u64) -> Result<(OpenFlags, bool), u64> {
    if flags & O_DIRECTORY != 0 {
        return Err(ENOTDIR);
    }
    let (read, write) = match flags & O_ACCMODE {
        0 => (true, false),
        O_WRONLY => (false, true),
        O_RDWR => (true, true),
        _ => return Err(EINVAL),
    };
    Ok((
        OpenFlags {
            read,
            write,
            create: flags & O_CREAT != 0,
            truncate: flags & O_TRUNC != 0,
            exclusive: flags & O_EXCL != 0,
        },
        flags & O_APPEND != 0,
    ))
}

pub struct Supervisor<'a, H: Host> {
    host: &'a mut H,
    process: Process,
    config: Config,
    random: crate::random::ChildRandom,
    /// Where bytes stop between the child and the host; its length is the
    /// most one piece of a read or write moves.
    buffer: &'a mut [u8],
    /// Next free address in the arena; mappings are never reused.
    next: u64,
    files: [Option<Descriptor>; MAX_FILES],
    /// The first calls (number, first argument, trap address), for a
    /// failure report.
    pub trace: [(u64, u64, u64); 24],
    unknown: [u64; 16],
    unknown_count: usize,
    pub requests: u32,
    deadline: Option<u64>,
}

impl<'a, H: Host> Supervisor<'a, H> {
    /// `buffer` must not be empty.
    pub fn new(
        host: &'a mut H,
        process: Process,
        config: Config,
        random: crate::random::ChildRandom,
        buffer: &'a mut [u8],
    ) -> Self {
        assert!(!buffer.is_empty());
        let mut files = [None; MAX_FILES];
        for (fd, slot) in files.iter_mut().enumerate().take(3) {
            *slot = host.standard(fd as u64).map(|file| Descriptor {
                file,
                read: fd == 0,
                write: fd != 0,
                append: false,
                position: 0,
            });
        }
        Self {
            host,
            process,
            config,
            random,
            buffer,
            next: config.arena.0,
            files,
            trace: [(0, 0, 0); 24],
            unknown: [0; 16],
            unknown_count: 0,
            requests: 0,
            deadline: None,
        }
    }

    /// Call numbers the child made that this personality does not know.
    pub fn unanswered(&self) -> &[u64] {
        &self.unknown[..self.unknown_count]
    }

    fn copy_in(&self, request: &ForeignRequestV3, address: u64, out: &mut [u8]) -> Result<(), u64> {
        foreign::copy_from_child(self.process.child.raw(), request.request_id, address, out)
            .map_err(|_| EFAULT)
    }

    fn copy_out(&self, request: &ForeignRequestV3, address: u64, bytes: &[u8]) -> Answer {
        foreign::copy_to_child(self.process.child.raw(), request.request_id, address, bytes)
            .map(|()| 0)
            .map_err(|_| EFAULT)
    }

    /// A NUL-terminated path, read a page at a time so a string that ends
    /// just before an unmapped page is still read.
    fn path(
        &self,
        request: &ForeignRequestV3,
        address: u64,
        out: &mut [u8; MAX_PATH],
    ) -> Result<usize, u64> {
        let mut done = 0;
        while done < MAX_PATH {
            if self.deadline.is_some_and(|end| time() >= end) {
                return Err(ETIMEDOUT);
            }
            let at = address.checked_add(done as u64).ok_or(EFAULT)?;
            let piece = ((PAGE - at % PAGE) as usize).min(MAX_PATH - done);
            self.copy_in(request, at, &mut out[done..done + piece])?;
            if let Some(end) = out[done..done + piece].iter().position(|byte| *byte == 0) {
                return Ok(done + end);
            }
            done += piece;
        }
        Err(ENAMETOOLONG)
    }

    fn mutate(&self, request: &ForeignRequestV3, operation: u64, address: u64, pages: u64) -> bool {
        let mut done = 0;
        while done < pages {
            if self.deadline.is_some_and(|end| time() >= end) {
                return false;
            }
            let count = (pages - done).min(512);
            if declared::mutate(
                self.process.child,
                &Mutation {
                    version: 1,
                    operation,
                    region_index: self.process.arena_region,
                    address: address + done * PAGE,
                    pages: count,
                },
                request.request_id,
            )
            .is_err()
            {
                return false;
            }
            done += count;
        }
        true
    }

    fn mmap(&mut self, request: &ForeignRequestV3) -> Answer {
        let [_, length, _, flags, fd, _] = request.args;
        // Anonymous private memory only; MAP_FIXED is not offered.
        if flags & 0x1000 == 0 || flags & 0x10 != 0 || fd as i32 != -1 || length == 0 {
            return Err(EINVAL);
        }
        let shift = (flags >> 24) & 0xff;
        let alignment = if (12..=30).contains(&shift) {
            1 << shift
        } else {
            PAGE
        };
        let bytes = length
            .checked_add(PAGE - 1)
            .map(|bytes| bytes & !(PAGE - 1))
            .ok_or(ENOMEM)?;
        let address = (self.next + alignment - 1) & !(alignment - 1);
        if address
            .checked_add(bytes)
            .is_none_or(|end| end > self.config.arena.1)
        {
            return Err(ENOMEM);
        }
        if !self.mutate(request, REGION_MUTATION_BACK, address, bytes / PAGE) {
            return Err(ENOMEM);
        }
        self.next = address + bytes;
        Ok(address)
    }

    fn munmap(&mut self, request: &ForeignRequestV3) -> Answer {
        let [address, length, ..] = request.args;
        let bytes = length
            .checked_add(PAGE - 1)
            .map(|bytes| bytes & !(PAGE - 1))
            .ok_or(EINVAL)?;
        if address % PAGE != 0
            || address < self.config.arena.0
            || address.checked_add(bytes).is_none_or(|end| end > self.next)
        {
            return Err(EINVAL);
        }
        if !self.mutate(request, REGION_MUTATION_RELEASE, address, bytes / PAGE) {
            return Err(EINVAL);
        }
        Ok(0)
    }

    fn descriptor(&self, fd: u64) -> Result<Descriptor, u64> {
        self.files.get(fd as usize).copied().flatten().ok_or(EBADF)
    }

    fn open(&mut self, request: &ForeignRequestV3, path: u64, flags: u64) -> Answer {
        let (open, append) = open_flags(flags)?;
        let mut name = [0_u8; MAX_PATH];
        let length = self.path(request, path, &mut name)?;
        // The lowest free descriptor, as POSIX requires.
        let fd = self.files.iter().position(Option::is_none).ok_or(EMFILE)?;
        let file = self.host.open(&name[..length], open)?;
        self.files[fd] = Some(Descriptor {
            file,
            read: open.read,
            write: open.write,
            append,
            position: 0,
        });
        Ok(fd as u64)
    }

    fn close(&mut self, fd: u64) -> Answer {
        let closed = self.descriptor(fd)?;
        self.files[fd as usize] = None;
        if !self
            .files
            .iter()
            .flatten()
            .any(|other| other.file.id == closed.file.id)
        {
            self.host.close(closed.file.id);
        }
        Ok(0)
    }

    /// `read` and `pread`: from the host into the buffer, then into the
    /// child, a buffer at a time until `length` or a short read. A fault
    /// after some bytes arrived ends the call with those bytes.
    fn file_read(&mut self, request: &ForeignRequestV3, at: Option<u64>) -> Answer {
        let [fd, buffer, length, offset, ..] = request.args;
        let mut entry = self.descriptor(fd)?;
        if !entry.read {
            return Err(EBADF);
        }
        let mut position = match at {
            Some(_) if entry.file.stream => return Err(ESPIPE),
            Some(_) => positional(offset)?,
            None => entry.position,
        };
        let mut done = 0_u64;
        while done < length {
            if self.deadline.is_some_and(|end| time() >= end) {
                break;
            }
            let piece = piece(position, length - done, self.buffer.len());
            if piece == 0 {
                break;
            }
            let count = match self
                .host
                .read(entry.file.id, position, &mut self.buffer[..piece])
            {
                Ok(count) => count.min(piece),
                Err(errno) if done == 0 => return Err(errno),
                Err(_) => break,
            };
            if count == 0 {
                break;
            }
            let target = buffer.checked_add(done).ok_or(EFAULT)?;
            if let Err(errno) = self.copy_out(request, target, &self.buffer[..count]) {
                if done == 0 {
                    return Err(errno);
                }
                break;
            }
            done += count as u64;
            position += count as u64;
            if count < piece || entry.file.stream {
                break;
            }
        }
        if at.is_none() && !entry.file.stream {
            entry.position = position;
            self.files[fd as usize] = Some(entry);
        }
        Ok(done)
    }

    /// `write` and `pwrite`: from the child into the buffer, then to the
    /// host, a buffer at a time.
    fn file_write(&mut self, request: &ForeignRequestV3, at: Option<u64>) -> Answer {
        let [fd, buffer, length, offset, ..] = request.args;
        let mut entry = self.descriptor(fd)?;
        if !entry.write {
            return Err(EBADF);
        }
        let mut position = match at {
            Some(_) if entry.file.stream => return Err(ESPIPE),
            Some(_) => positional(offset)?,
            None if entry.append => self.host.size(entry.file.id).min(OFF_MAX),
            None => entry.position,
        };
        let mut done = 0_u64;
        while done < length {
            if self.deadline.is_some_and(|end| time() >= end) {
                break;
            }
            let piece = piece(position, length - done, self.buffer.len());
            if piece == 0 {
                if done == 0 {
                    return Err(EFBIG);
                }
                break;
            }
            let source = buffer.checked_add(done).ok_or(EFAULT)?;
            let child = self.process.child.raw();
            if foreign::copy_from_child(
                child,
                request.request_id,
                source,
                &mut self.buffer[..piece],
            )
            .is_err()
            {
                if done == 0 {
                    return Err(EFAULT);
                }
                break;
            }
            let count = match self
                .host
                .write(entry.file.id, position, &self.buffer[..piece])
            {
                Ok(count) => count.min(piece),
                Err(errno) if done == 0 => return Err(errno),
                Err(_) => break,
            };
            done += count as u64;
            position += count as u64;
            if count < piece {
                break;
            }
        }
        if at.is_none() && !entry.file.stream {
            entry.position = position;
            self.files[fd as usize] = Some(entry);
        }
        Ok(done)
    }

    /// struct stat (FreeBSD 12 and later), 224 bytes.
    fn fstat(&mut self, request: &ForeignRequestV3) -> Answer {
        let [fd, buffer, ..] = request.args;
        let entry = self.descriptor(fd)?;
        let (mode, size): (u16, u64) = if entry.file.stream {
            (0o020620, 0)
        } else {
            (0o100644, self.host.size(entry.file.id))
        };
        let mut stat = [0_u8; 224];
        stat[8..16].copy_from_slice(&entry.file.id.to_le_bytes());
        stat[16..24].copy_from_slice(&1_u64.to_le_bytes());
        stat[24..26].copy_from_slice(&mode.to_le_bytes());
        stat[112..120].copy_from_slice(&size.to_le_bytes());
        stat[120..128].copy_from_slice(&size.div_ceil(512).to_le_bytes());
        // st_blksize: what stdio sizes its buffer by.
        let block = (self.buffer.len() as u32).max(512);
        stat[128..132].copy_from_slice(&block.to_le_bytes());
        self.copy_out(request, buffer, &stat)
    }

    fn lseek(&mut self, request: &ForeignRequestV3) -> Answer {
        let [fd, offset, whence, ..] = request.args;
        let mut entry = self.descriptor(fd)?;
        if entry.file.stream {
            return Err(ESPIPE);
        }
        let base = match whence {
            0 => 0,
            1 => entry.position,
            2 => self.host.size(entry.file.id),
            _ => return Err(EINVAL),
        };
        let position = base.checked_add_signed(offset as i64).ok_or(EINVAL)?;
        if position > OFF_MAX {
            return Err(EINVAL);
        }
        entry.position = position;
        self.files[fd as usize] = Some(entry);
        Ok(position)
    }

    /// The supervisor's own user-mode source; the kernel offers none.
    fn getrandom(&mut self, request: &ForeignRequestV3) -> Answer {
        let [buffer, length, ..] = request.args;
        let count = (length as usize).min(self.buffer.len());
        let deadline = self.deadline;
        for chunk in self.buffer[..count].chunks_mut(16) {
            if deadline.is_some_and(|end| time() >= end) {
                return Err(ETIMEDOUT);
            }
            let draw = self.random.next_child().map_err(|_| ENOSYS)?;
            chunk.copy_from_slice(&draw[..chunk.len()]);
        }
        self.copy_out(request, buffer, &self.buffer[..count])?;
        Ok(count as u64)
    }

    fn sysarch(&mut self, request: &ForeignRequestV3) -> Answer {
        // AMD64_SET_FSBASE and AMD64_SET_TLSBASE: the argument points at the
        // new base. One thread, so the two mean the same here.
        if !matches!(request.args[0], 129 | 136) {
            return Err(EINVAL);
        }
        let mut base = [0_u8; 8];
        self.copy_in(request, request.args[1], &mut base)?;
        declared::set_supervised_thread_pointer(
            self.process.child,
            u64::from_le_bytes(base),
            request.request_id,
        )
        .map(|()| 0)
        .map_err(|_| EINVAL)
    }

    fn answer(&mut self, request: &ForeignRequestV3) -> Answer {
        let args = request.args;
        match request.number {
            3 => self.file_read(request, None),
            4 => self.file_write(request, None),
            5 => self.open(request, args[0], args[1]),
            // openat, relative to the current directory only.
            499 if args[0] as i32 == AT_FDCWD => self.open(request, args[1], args[2]),
            499 => Err(EACCES),
            6 => self.close(args[0]),
            20 => Ok(request.pid),
            54 => Err(ENOTTY),
            58 | 500 => Err(ENOENT),
            73 => self.munmap(request),
            // mprotect, madvise: the arena stays read-write and backed.
            74 | 75 => Ok(0),
            165 => self.sysarch(request),
            // __sysctl: nothing is offered; libc falls back to the auxiliary vector.
            202 => Err(ENOENT),
            // clock_gettime: this supervisor's own tick count, as a timespec.
            232 => {
                let ticks = crate::time();
                let mut time = [0_u8; 16];
                time[..8].copy_from_slice(&(ticks / 1000).to_le_bytes());
                time[8..].copy_from_slice(&(ticks % 1000 * 1_000_000).to_le_bytes());
                self.copy_out(request, args[1], &time)
            }
            253 => Ok(0),
            // sigprocmask, sigaction: one thread, no signals; old state reads as empty.
            340 if args[2] != 0 => self.copy_out(request, args[2], &[0; 16]),
            416 if args[2] != 0 => self.copy_out(request, args[2], &[0; 32]),
            340 | 416 => Ok(0),
            // thr_self
            432 => self.copy_out(request, args[0], &100_001_u64.to_le_bytes()),
            475 => self.file_read(request, Some(args[3])),
            476 => self.file_write(request, Some(args[3])),
            477 => self.mmap(request),
            478 => self.lseek(request),
            551 => self.fstat(request),
            563 => self.getrandom(request),
            // cpuset_getaffinity, exterrctl: declined; libc carries on.
            487 | 592 => Err(ENOSYS),
            number => {
                if !self.unknown[..self.unknown_count].contains(&number)
                    && self.unknown_count < self.unknown.len()
                {
                    self.unknown[self.unknown_count] = number;
                    self.unknown_count += 1;
                }
                Err(ENOSYS)
            }
        }
    }

    /// The child's end, with the faulting PC when it faulted.
    fn ended(&self, ticks: u64) -> Result<(Outcome, u64), Error> {
        foreign::wait_outcome_pc(self.process.child, ticks)
    }

    /// Answers the child until it ends. The error names the step that
    /// failed on the supervisor's side.
    pub fn serve(&mut self) -> Result<(Outcome, u64), &'static str> {
        let child = self.process.child.raw();
        let deadline = time().saturating_add(self.config.end_ticks.saturating_add(1));
        self.deadline = Some(deadline);
        loop {
            let mut idle = 0_u32;
            let request = loop {
                timeout_before(deadline).map_err(|_| "service deadline")?;
                match foreign::read(child) {
                    Ok(request) => break request,
                    Err(Error::Again) => {
                        // A child that faulted will never trap again.
                        idle += 1;
                        if idle.is_multiple_of(64)
                            && let Ok(end) = self.ended(1)
                        {
                            return Ok(end);
                        }
                        crate::yield_now();
                    }
                    Err(_) => return Err("read"),
                }
            };
            if let Some(slot) = self.trace.get_mut(self.requests as usize) {
                *slot = (request.number, request.args[0], request.trap_pc);
            }
            self.requests += 1;
            if self.requests > self.config.max_requests {
                return Err("too-many-requests");
            }
            // exit: the verdict is this supervisor's reading of FreeBSD call 1.
            if request.number == 1 {
                foreign::reply(
                    child,
                    &ForeignReplyV3::end(&request, request.args[0] as i32),
                )
                .map_err(|_| "end")?;
                let ticks = timeout_before(deadline).map_err(|_| "service deadline")?;
                return self.ended(ticks).map_err(|_| "wait");
            }
            let answer = self.answer(&request);
            timeout_before(deadline).map_err(|_| "service deadline")?;
            foreign::reply(child, &reply_for(&request, answer)).map_err(|_| "reply")?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf_image::FileContent;

    fn request() -> ForeignRequestV3 {
        ForeignRequestV3 {
            convention: CONVENTION_X64_SYSCALL_SYSV,
            tag: u64::from(TAG),
            pid: 7,
            incarnation: 3,
            request_id: 9,
            trap_pc: 0x20_1000,
            next_pc: 0x20_1002,
            number: 4,
            args: [1, 2, 3, 4, 5, 6],
            kind: 1,
            thread: 0,
        }
    }

    #[test]
    fn results_use_the_bsd_carry_convention_and_leave_rdx_alone() {
        let ok = reply_for(&request(), Ok(42));
        assert_eq!(ok.set, REPLY_SET_RESULT0 | REPLY_SET_CARRY);
        assert_eq!((ok.result0, ok.carry, ok.result1), (42, 0, 0));
        assert_eq!((ok.request_id, ok.tag), (9, u64::from(TAG)));
        let error = reply_for(&request(), Err(ENOENT));
        assert_eq!((error.result0, error.carry), (ENOENT, 1));
        // Bytes reach the child by supervised copy, never in the reply.
        for reply in [ok, error] {
            assert_eq!((reply.destination, reply.payload_len), (0, 0));
            assert_eq!(ForeignReplyV3::from_bytes(&reply.to_bytes()), Some(reply));
        }
    }

    #[test]
    fn offsets_stay_within_off_max() {
        assert_eq!(positional(OFF_MAX), Ok(OFF_MAX));
        // A negative off_t, as the register carries it.
        assert_eq!(positional(-1_i64 as u64), Err(EINVAL));
        assert_eq!(positional(OFF_MAX + 1), Err(EINVAL));
        assert_eq!(piece(0, 10, 4096), 10);
        assert_eq!(piece(0, 1 << 20, 4096), 4096);
        assert_eq!(piece(OFF_MAX - 3, 1 << 20, 4096), 3);
        assert_eq!(piece(OFF_MAX, 1 << 20, 4096), 0);
        // A position never exceeds OFF_MAX, so adding a piece cannot wrap.
        let position = OFF_MAX - 3;
        assert!(
            position
                .checked_add(piece(position, u64::MAX, usize::MAX) as u64)
                .is_some()
        );
    }

    #[test]
    fn open_flags_decode_freebsd_access_modes() {
        let (read_only, append) = open_flags(0x10_0000).unwrap();
        assert_eq!(
            (read_only.read, read_only.write, append),
            (true, false, false)
        );
        let (write, append) = open_flags(O_WRONLY | O_CREAT | O_TRUNC | O_APPEND).unwrap();
        assert_eq!(
            write,
            OpenFlags {
                read: false,
                write: true,
                create: true,
                truncate: true,
                exclusive: false,
            }
        );
        assert!(append);
        let (both, _) = open_flags(O_RDWR | O_EXCL | O_CREAT).unwrap();
        assert!(both.read && both.write && both.exclusive);
        assert_eq!(open_flags(3), Err(EINVAL));
        assert_eq!(open_flags(O_DIRECTORY), Err(ENOTDIR));
    }

    #[test]
    fn the_declaration_is_trampoline_loads_arena_guard_stack() {
        let mut image = Image {
            entry: 0x20_1000,
            program_header: 0x20_0040,
            program_header_entry: 56,
            program_header_count: 3,
            abi_version: 1_501_000,
            image_end: 0x20_3000,
            regions: [Region::EMPTY; 4],
            sources: [FileContent::EMPTY; 4],
            region_count: 2,
        };
        image.regions[0] = plain(
            0x20_0000,
            0x20_1000,
            0x20_0000,
            Permissions::READ,
            Kind::Image,
        );
        image.regions[1] = plain(
            0x20_1000,
            0x20_3000,
            0x20_1000,
            Permissions::READ_EXECUTE,
            Kind::Image,
        );
        let config = Config {
            trampoline: 0x1f_f000,
            arena: (0x1000_0000, 0x1100_0000),
            stack: Stack {
                top: 0x3000_0000,
                bytes: 0x2_0000,
            },
            frame_budget: 1,
            end_ticks: 1,
            max_requests: 1,
        };
        let (all, count, arena) = regions(&image, &config);
        assert_eq!((count, arena), (6, 3));
        assert_eq!((all[0].start, all[0].content_bytes), (0x1f_f000, 30));
        assert_eq!(all[0].permissions, Permissions::READ_EXECUTE);
        assert_eq!(all[1..3], image.regions[..2]);
        // The arena starts with no page backed.
        assert_eq!(all[3].kind, Kind::Anonymous);
        assert_eq!(all[3].initial_start, all[3].end);
        assert_eq!(all[4].kind, Kind::Guard);
        assert_eq!((all[4].start, all[4].end), (0x2ffd_f000, 0x2ffe_0000));
        assert_eq!(all[5].kind, Kind::Stack);
        assert_eq!((all[5].start, all[5].end), (0x2ffe_0000, 0x3000_0000));
        assert_eq!(all[5].content_address, 0x2fff_f000);
        // No two declared regions overlap.
        for (index, region) in all[..count].iter().enumerate() {
            for other in &all[index + 1..count] {
                assert!(region.end <= other.start || other.end <= region.start);
            }
        }
    }
}
