//! ABSD's initial `int 0x80` userspace ABI.

pub const SYS_WRITE: u64 = 1;
pub const SYS_YIELD: u64 = 2;
pub const SYS_EXIT: u64 = 3;
pub const SYS_GETPID: u64 = 4;
pub const SYS_SPAWN: u64 = 5;
pub const SYS_WAIT: u64 = 6;
pub const SYS_MAP: u64 = 7;
pub const SYS_UNMAP: u64 = 8;
/// `protect(address, pages, protection)`: runtime anonymous pages only.
/// 0 selects read-write and 1 selects read-execute. The opt-in executable
/// memory experiment also accepts 2 (read-only) and 3 (no access).
pub const SYS_PROTECT: u64 = 83;
pub const SYS_CLOSE: u64 = 9;
pub const SYS_CELL_CREATE: u64 = 10;
pub const SYS_CELL_READ: u64 = 11;
pub const SYS_CELL_TRANSITION: u64 = 12;
pub const SYS_DUPLICATE: u64 = 13;
pub const SYS_CELL_WAIT: u64 = 14;
pub const SYS_READ: u64 = 15;
pub const SYS_PIPE_CREATE: u64 = 16;
pub const SYS_TIME: u64 = 17;
pub const SYS_SLEEP: u64 = 18;
/// Private paired-image root-init presentation control, not an application API.
/// `(owned Console WRITE, mode 0=kernel/1=managed, reserved=0)`.
pub const SYS_CONSOLE_PRESENTATION: u64 = 0x7fc4;
/// Root init's bounded diagnostic write (Console WRITE, address, length).
pub const SYS_CONSOLE_DIAGNOSTIC: u64 = 0x7fc9;
/// Complete the current RT instance and wait for its next phase release.
/// Refused unless already admitted by kernel configuration; grants no priority.
pub const SYS_RT_NEXT: u64 = 39;
pub const SYS_INFO: u64 = 19;
pub const SYS_KILL: u64 = 20;
/// kill(0, KILL_MODE_QUERY, 0) returns KILL_END_INTENT_V1 exactly.
/// Old kernels reject handle zero and cannot falsely negotiate this mode.
pub const KILL_MODE_SYNC: u64 = 0;
pub const KILL_MODE_END_INTENT: u64 = 1;
pub const KILL_MODE_QUERY: u64 = 2;
pub const KILL_END_INTENT_V1: i64 = 0x4b494c4c0001;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KillMode {
    Synchronous,
    EndIntent,
    Query,
}
impl KillMode {
    pub fn decode(mode: u64, reserved: u64) -> Result<Self, i64> {
        if reserved != 0 {
            return Err(ERROR_INVALID);
        }
        match mode {
            KILL_MODE_SYNC => Ok(Self::Synchronous),
            KILL_MODE_END_INTENT => Ok(Self::EndIntent),
            KILL_MODE_QUERY => Ok(Self::Query),
            _ => Err(ERROR_INVALID),
        }
    }
}
pub const SYS_TRANSFER: u64 = 21;
pub const SYS_SPAWN_MANY_COPY: u64 = 22;
/// Block storage: fixed 512-byte sectors on the one probed device.
pub const SYS_BLOCK_INFO: u64 = 24;
pub const SYS_BLOCK_READ: u64 = 25;
pub const SYS_BLOCK_WRITE: u64 = 26;
pub const SYS_BLOCK_FLUSH: u64 = 27;
// 28 was `stop(code)`, gated on the boot mode rather than on a handle:
// any process of a durable boot could end the machine. It is retired and
// answers `-38`; `machine_stop` (37) replaces it.
/// `boot_id(address)`: stores this boot's 16-byte identity, drawn once from
/// RDRAND the first time anything asks. Every process of one boot sees the
/// same bytes; no two boots share them. Without RDRAND it is refused.
pub const SYS_BOOT_ID: u64 = 29;
pub const BOOT_ID_BYTES: usize = 16;
/// `wall_clock()`: seconds since the Unix epoch read from the CMOS RTC,
/// whole seconds only, the RTC declared to hold UTC (kernel `src/rtc.rs`).
/// Returned directly (non-negative). `ERROR_IO` when no stable, valid
/// calendar reading can be taken; the kernel never substitutes a value.
pub const SYS_WALL_CLOCK: u64 = 30;
/// `spawn_image(request, flags, 0)`: like `spawn_many_copy`, but the program
/// is a static ELF64 image in the caller's own memory instead of a catalog
/// index. `request` points to a [`SpawnImageRequest`] record; `flags` may
/// carry `SPAWN_NO_SPAWN`, `SPAWN_PARENT_BOUND_V1` and, in a `linux-l1`
/// kernel only, `SPAWN_LINUX`, and no other bit; the third argument is
/// reserved and must be zero. The kernel copies and validates the image
/// with the same loader the catalog uses; the child is multi-start. See
/// `docs/PROCESS-STARTUP.md`.
pub const SYS_SPAWN_IMAGE: u64 = 31;
/// Size of the [`SpawnImageRequest`] record in userspace memory.
pub const SPAWN_IMAGE_REQUEST_BYTES: usize = 32;
/// File-size policy bound matching the 60 MiB user image window. Placement,
/// leaf tables and physical memory remain separately checked by the loader.
pub const MAX_SPAWN_IMAGE_BYTES: u64 = 60 << 20;
/// Staged image construction; see docs/PROCESS-STARTUP.md. ABI generation 2.
/// begin(request, flags, 0): five LE words [prefix, prefix_bytes, file_bytes,
/// copies, copy_count]. Returns a caller-owned staging token, not a handle.
pub const SYS_SPAWN_BEGIN: u64 = 48;
/// load(token, request, 0): three LE words [file_offset, source, bytes].
/// Strictly sequential nonempty chunks; any refusal aborts own staging.
pub const SYS_SPAWN_LOAD: u64 = 49;
/// commit(token, 0, 0): publish only after every file byte has been supplied.
pub const SYS_SPAWN_COMMIT: u64 = 50;
/// abort(token, 0, 0): discard the unpublished child and all its resources.
pub const SYS_SPAWN_ABORT: u64 = 51;
/// Reserve actual target before constructing its ordinary pipe handles.
/// construct(0,0,0) queries this path and returns SPAWN_CONSTRUCT_V1 exactly.
pub const SYS_SPAWN_CONSTRUCT: u64 = 52;
/// attach(token, request, 0): two LE words [copies, count], single use.
pub const SYS_SPAWN_ATTACH: u64 = 53;
/// Init-only installation in its exact owned FILE_SERVER child.
/// (Console WRITE, Process KILL, reserved=0); returns child-local capability.
pub const SYS_FSD_ISSUER_MINT: u64 = 54;
/// Authenticate the current FSD issuer capability, reserved arguments zero.
pub const SYS_FSD_ISSUER_HELLO: u64 = 55;
/// Init enrolls its exact owned spawn-capable workload child as sshd.
/// (Console WRITE, Process KILL, reserved=0); no capability is copied.
pub const SYS_FSD_CONSTRUCTOR_ENROLL: u64 = 56;
/// Issuer-only read-only stage query: (issuer, [constructor, token, output], 0).
/// Output is six LE words [constructor, child, token, account slot, issue, root].
/// Refuses partial LOAD and never consumes or replaces the constructor's stage.
pub const SYS_FSD_TARGET: u64 = 57;
pub const FSD_TARGET_V1: i64 = 0x465344540001;
pub const FSD_TARGET_REQUEST_BYTES: usize = 24;
pub const FSD_TARGET_BYTES: usize = 48;
/// Current-process association status, all arguments zero. Returns zero
/// without an association, exact FSD_ACCOUNT_V1 for a live full generation,
/// or an error for a closing/stale association. No lease or resource is granted.
/// With `(address, FSD_ACCOUNT_USAGE_V1, 0)` it also writes the caller's own
/// account occupancy (see `FSD_ACCOUNT_USAGE_V1`).
pub const SYS_FSD_ACCOUNT_MODE: u64 = 58;
/// Allocate an ordinary pipe for the caller-owned unattached Created target.
pub const SYS_CONSTRUCTION_PIPE: u64 = 59;
/// Issuer-only charged preparation: (issuer handle, request pointer, zero).
pub const SYS_FSD_PREPARE: u64 = 60;
/// Eight LE words [constructor, token, source kind, source row, source issue,
/// serial, digest pointer, output pointer]. Root kind0 requires zero row/issue;
/// lease kind1 uses its full reference. Digest is 32 bytes. Output is four words
/// [R row,R issue,original deadline,phase | fresh<<63], phase0..4 is
/// PREPARING,READY,COMMITTED,CANCELLED,RETIRED. Identity alone grants no rights.
pub const FSD_PREPARE_REQUEST_BYTES: usize = 64;
pub const FSD_PREPARED_BYTES: usize = 32;
pub const FSD_PREPARED_V1: i64 = 0x465344500001;

/// Issuer-only combined pipe allocation: (issuer handle, R slot, R issue).
pub const SYS_FSD_PIPE: u64 = 61;
/// Issuer-only pair finish: (issuer handle, eight-word request pointer, zero).
pub const SYS_FSD_FINISH: u64 = 62;
/// Constructor-owned publication: (own staging token, R row, R issue).
/// Returns its original process handle, or zero on committed replay after close.
pub const SYS_SPAWN_COMMIT_R: u64 = 63;
/// Issuer indexed observation: (issuer handle,row,256byte output). Empty=>0.
pub const SYS_FSD_STATUS: u64 = 64;
pub const SYS_FSD_CANCEL: u64 = 65;
pub const SYS_FSD_FENCE: u64 = 66;
pub const SYS_FSD_RETIRE: u64 = 67;
pub const FSD_STATUS_BYTES: usize = 256;
pub const FSD_STATUS_V1: i64 = 0x465344530001;

/// [R row, R issue, constructor, token, request server-read, request child-write,
/// reply child-read, reply server-write], all LE u64. No caller digest is trusted.
pub const FSD_FINISH_REQUEST_BYTES: usize = 64;
pub const FSD_FINISHED_V1: i64 = 0x465344460001;

/// Two LE words [row, issue]; identifiers require scoped issuer/constructor checks.
pub const FSD_RESERVATION_BYTES: usize = 16;
pub const FSD_RESERVATION_V1: i64 = 0x465344520001;
pub const FSD_ACCOUNT_V1: i64 = 0x465344410001;
/// `fsd_account_mode(address, FSD_ACCOUNT_USAGE_V1, 0)`: the caller's own
/// account occupancy, written as `FSD_ACCOUNT_USAGE_BYTES` (ten LE words:
/// records, record limit, leases, lease limit, then used and per-account
/// quota of the Ordinary, Fsd and Startup pipe classes). Returns
/// `FSD_ACCOUNT_V1` after writing, zero (nothing written) without an
/// association, or the plain call's errors. Reports, never reserves.
pub const FSD_ACCOUNT_USAGE_V1: u64 = 0x465341550001;
pub const FSD_ACCOUNT_USAGE_BYTES: usize = 80;

pub const FSD_CONSTRUCTOR_V1: i64 = 0x465344430001;
pub const FSD_ISSUER_V1: i64 = 0x465344490001;
pub const SPAWN_CONSTRUCT_V1: i64 = 0x535047330001;
/// Five LE words [prefix, prefix_bytes, image_bytes, ordinary_count, rights].
/// `rights` may contain only RIGHT_EXECUTE_MEMORY; zero requests no grant.
pub const SPAWN_CONSTRUCT_REQUEST_BYTES: usize = 40;
/// Two LE addresses [declared BEGIN record, declared region records].
/// LOAD uses the declared region LOAD record for this kind of token.
pub const SPAWN_CONSTRUCT_DECLARED_BYTES: usize = 16;
pub const SPAWN_CONSTRUCT_DECLARED_PROBE: u64 = 0x4144_494d;
pub const SPAWN_CONSTRUCT_DECLARED_V1: i64 = 0x4144_494d_0001;
/// Test builds only: construct(phase, 0, probe) fails the caller's next
/// successfully reached declared construction phase before publication.
pub const SPAWN_CONSTRUCT_DECLARED_FAIL_PROBE: u64 = 0x4144_464c;
pub const SPAWN_CONSTRUCT_DECLARED_FAIL_BEGIN: u64 = 1;
pub const SPAWN_CONSTRUCT_DECLARED_FAIL_LOAD: u64 = 2;
pub const SPAWN_CONSTRUCT_DECLARED_FAIL_COMMIT: u64 = 3;
pub const SPAWN_ATTACH_REQUEST_BYTES: usize = 16;
pub const SPAWN_BEGIN_REQUEST_BYTES: usize = 40;
pub const SPAWN_LOAD_REQUEST_BYTES: usize = 24;
pub const SPAWN_CHUNK_BYTES: usize = 65536;
/// Optional display label for a staged child: `construct` and `begin` take a
/// pointer to this record in arg2 (zero: no label). Two parts, [len: LE u64]
/// then 32 bytes: 1..=32 bytes from [A-Za-z0-9._+-], the rest zero. The label
/// is what the parent declares for the operator to read (like argv[0]); the
/// kernel bounds its bytes but never verifies it, so nothing may treat it as
/// the executable's identity or key policy on it.
pub const SPAWN_DISPLAY_LABEL_RECORD_BYTES: usize = 40;
pub const SPAWN_DISPLAY_LABEL_MAX: usize = 32;
/// construct(0, 0, SPAWN_DISPLAY_LABEL_PROBE) returns SPAWN_DISPLAY_LABEL_V1
/// on a kernel that accepts labels. An older kernel refuses any nonzero arg2
/// with ERROR_INVALID, so a runtime probes once and sends no label there.
pub const SPAWN_DISPLAY_LABEL_PROBE: u64 = 0x4c41_424c;
pub const SPAWN_DISPLAY_LABEL_V1: i64 = 0x4c41_424c_0001;
/// construct(0, 0, SPAWN_CRASH_RECORD_PROBE) returns SPAWN_CRASH_RECORD_V1 on
/// a kernel that takes `SPAWN_CRASH_RECORD`. Any other answer means it does
/// not (an older kernel refuses or misreads the nonzero arg2), so a runtime
/// probes once and never sends the flag there.
pub const SPAWN_CRASH_RECORD_PROBE: u64 = 0x4352_5348;
pub const SPAWN_CRASH_RECORD_V1: i64 = 0x4352_5348_0001;
/// construct(0, 0, SPAWN_CRASH_RECORD_INHERIT_PROBE) returns
/// SPAWN_CRASH_RECORD_INHERIT_V1 on a kernel that takes
/// `SPAWN_CRASH_RECORD_INHERIT`; any other answer means it does not.
pub const SPAWN_CRASH_RECORD_INHERIT_PROBE: u64 = 0x4352_5349;
pub const SPAWN_CRASH_RECORD_INHERIT_V1: i64 = 0x4352_5349_0001;
/// construct(0, 0, SPAWN_EXECUTE_MEMORY_PROBE) negotiates the spawn-time
/// process execute-memory request. An old kernel refuses the nonzero word.
pub const SPAWN_EXECUTE_MEMORY_PROBE: u64 = 0x4558_4543;
pub const SPAWN_EXECUTE_MEMORY_V1: i64 = 0x4558_4543_0001;

/// A spawn's crash-record request (#231), split off its flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CrashRequest {
    Off,
    On,
    /// Resolved at publication from the caller's live flag.
    Inherit,
}

impl CrashRequest {
    /// Strips `SPAWN_CRASH_RECORD` and `SPAWN_CRASH_RECORD_INHERIT` from
    /// `flags` for the strict parsers. Both at once is ERROR_INVALID.
    pub fn split(flags: u64) -> Result<(u64, Self), i64> {
        let rest = flags & !(SPAWN_CRASH_RECORD | SPAWN_CRASH_RECORD_INHERIT);
        match (
            flags & SPAWN_CRASH_RECORD != 0,
            flags & SPAWN_CRASH_RECORD_INHERIT != 0,
        ) {
            (false, false) => Ok((rest, Self::Off)),
            (true, false) => Ok((rest, Self::On)),
            (false, true) => Ok((rest, Self::Inherit)),
            (true, true) => Err(ERROR_INVALID),
        }
    }
    /// The child's flag at publication, given the caller's live flag then.
    pub fn resolve(self, caller_live: bool) -> bool {
        match self {
            Self::Off => false,
            Self::On => true,
            Self::Inherit => caller_live,
        }
    }
}

/// A validated, zero-padded display label (see SPAWN_DISPLAY_LABEL_RECORD_BYTES).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisplayLabel {
    len: u8,
    bytes: [u8; SPAWN_DISPLAY_LABEL_MAX],
}

impl DisplayLabel {
    pub const NONE: Self = Self {
        len: 0,
        bytes: [0; SPAWN_DISPLAY_LABEL_MAX],
    };

    pub const fn byte_allowed(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-')
    }

    /// The canonical record only: length 1..=32, allowed bytes, zero padding.
    pub fn parse(raw: &[u8; SPAWN_DISPLAY_LABEL_RECORD_BYTES]) -> Option<Self> {
        let len = u64::from_le_bytes(raw[..8].try_into().unwrap());
        if len == 0 || len > SPAWN_DISPLAY_LABEL_MAX as u64 {
            return None;
        }
        let len = len as usize;
        let body = &raw[8..];
        if !body[..len].iter().all(|&byte| Self::byte_allowed(byte))
            || body[len..].iter().any(|&byte| byte != 0)
        {
            return None;
        }
        let mut bytes = [0; SPAWN_DISPLAY_LABEL_MAX];
        bytes.copy_from_slice(body);
        Some(Self {
            len: len as u8,
            bytes,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Five LE words: length, then the zero-padded bytes.
    pub fn words(&self) -> [u64; 5] {
        let mut words = [self.len as u64, 0, 0, 0, 0];
        for (index, word) in words[1..].iter_mut().enumerate() {
            *word = u64::from_le_bytes(self.bytes[index * 8..index * 8 + 8].try_into().unwrap());
        }
        words
    }
}
/// `frame_stats(address)`: stores the physical frame allocator's counts as
/// a [`FrameStats`] record. The handler runs with interrupts disabled on
/// the one CPU, so the counts are one consistent state of the allocator at
/// the instant of the call, not an estimate or an average. Only frames the
/// allocator tracks are counted: those the firmware memory map marked
/// usable and the kernel tracks (below its disclosed limit, at most 64 GiB
/// on x86), minus the ranges reserved at boot (low memory, the kernel
/// image, boot information, modules, the frame table). Every frame a
/// process or the kernel holds through the allocator is allocated,
/// including page tables and the calling process's own frames.
pub const SYS_FRAME_STATS: u64 = 35;
/// Size of the [`FrameStats`] record in userspace memory.
pub const FRAME_STATS_BYTES: usize = 32;
/// `allocation_limit` when no limit is set (the normal case; a limit exists
/// only while the kernel's own exhaustion test runs).
pub const FRAME_LIMIT_NONE: u64 = u64::MAX;

/// The `frame_stats` record: four little-endian words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameStats {
    /// Tracked frames that are free now.
    pub free_frames: u64,
    /// Tracked frames allocated now, to any owner.
    pub allocated_frames: u64,
    /// The ceiling on `allocated_frames`, or [`FRAME_LIMIT_NONE`].
    pub allocation_limit: u64,
    /// Bytes per frame (the page size).
    pub frame_bytes: u64,
}

impl FrameStats {
    pub fn to_bytes(self) -> [u8; FRAME_STATS_BYTES] {
        let mut bytes = [0u8; FRAME_STATS_BYTES];
        for (index, word) in [
            self.free_frames,
            self.allocated_frames,
            self.allocation_limit,
            self.frame_bytes,
        ]
        .into_iter()
        .enumerate()
        {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: [u8; FRAME_STATS_BYTES]) -> Self {
        let word = |index: usize| {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
            u64::from_le_bytes(raw)
        };
        Self {
            free_frames: word(0),
            allocated_frames: word(1),
            allocation_limit: word(2),
            frame_bytes: word(3),
        }
    }
}

/// `pipe_info(handle, address)`: stores a [`PipeInfo`] record for the pipe
/// `handle` names, without moving any byte and without blocking. Any
/// handle to the pipe will do, whatever its rights: the record reveals
/// only how full the pipe is and how many handles can read and write it.
/// `-9` for a stale handle or one that is not a pipe, `-14` for a record
/// that is not writable user memory. A server that holds one end of many
/// pipes can inspect them with it or wait using `wait_readable`, and learns when
/// every other holder of an end is gone even while it, or a keeper of
/// spare ends, still holds a copy (docs/PROCESS-STARTUP.md, "File server").
pub const SYS_PIPE_INFO: u64 = 36;
/// Introduced as an additive ABI 1 call; kernels predating it return -38.
/// `wait_readable(handles_ptr, count, timeout_ticks)` consumes no bytes and
/// returns positional readiness bits for 1..11 readable Pipe/Console handles.
/// Pipe data or EOF is level-ready. All members are revalidated, including
/// full handle and object generations. Readiness is notification, not a
/// promise that a subsequent read cannot block or fail. Timeout 0 waits
/// indefinitely; u64::MAX polls (zero mask when idle); finite expiry is -110.
/// See docs/WAIT-READABLE.md. The current ABI generation is 2.
pub const SYS_WAIT_READABLE: u64 = 0x7fa8;
/// Read-only framebuffer terminal geometry in schema 1. Arguments are
/// (1, 0, 0). The low 16 bits of a positive result are columns and the
/// next 16 are rows. An unsupported renderer/geometry returns -19.
// C9 trial: 0x7fd6 is C8's pointer call (src/syscalls/display.rs); the
// terminal geometry call moves to the next free number. NEEDS-REVIEW.
pub const SYS_CONSOLE_CELL_SIZE: u64 = 0x7fd7;
/// Introduced as an additive ABI 2 call; kernels predating it return -38.
/// `wait_outcome_pc(handle, record, timeout)` is `wait` writing the
/// `OUTCOME_PC_BYTES` record: the unchanged 32-byte outcome, then the
/// faulting instruction's address (zero unless the child faulted). The PC
/// goes only to the holder of the child's wait right, as the fault address
/// does; it is never part of the observation record. `wait` itself is
/// unchanged and never writes more than `OUTCOME_BYTES`.
pub const SYS_WAIT_OUTCOME_PC: u64 = 0x7faa;
/// Introduced as an additive ABI 2 call; kernels predating it return -38.
/// `wait_crash_record(handle, record, timeout)` is `wait` writing the
/// `CRASH_RECORD_BYTES` record: the `OUTCOME_PC_BYTES` record, then a
/// [`CrashRegs`] header word and the faulted child's general-purpose
/// registers at the fault. Registers are present only for a fault of a child
/// its original parent spawned with `SPAWN_CRASH_RECORD`; otherwise the
/// header and every register word are zero. Never floating-point or vector
/// state, never on serial or in the observation record.
pub const SYS_WAIT_CRASH_RECORD: u64 = 0x7fab;
/// `keyboard_control(handle, op, arg)`, introduced in ABI 1 and retained in ABI 2.
/// See docs/KEYBOARD.md.
/// All keyboard handles reject interprocess copies, including rights 0.
pub const SYS_KEYBOARD_CONTROL: u64 = 0x7fa9;
pub const KEYBOARD_OPEN_ADMIN: u64 = 0;
pub const KEYBOARD_DESIGNATE_SELF: u64 = 1;
// Operation 2 is unused and rejected.
pub const KEYBOARD_CLAIM: u64 = 3;
pub const KEYBOARD_REVOKE: u64 = 4;
pub const WAIT_READABLE_MAX: usize = 11;
pub const WAIT_READABLE_POLL: u64 = u64::MAX;
/// Size of the [`PipeInfo`] record in userspace memory.
pub const PIPE_INFO_BYTES: usize = 32;
/// Issuer-mint query `(0,0,FSD_BOOTSTRAP_V1)` negotiates both bootstrap
/// classified pipe creation and atomic physical-profile activation.
pub const FSD_BOOTSTRAP_V1: i64 = 0x465342310001;

/// `machine_stop(handle, code)`: abrupt machine stop at a named
/// application point. `handle` must name the machine object with
/// [`MACHINE_RIGHT_STOP`]; `code` lies in `STOP_CODE_MIN..=STOP_CODE_MAX`.
/// QEMU exits at once through the debug-exit device with status
/// `4 * code + 3`, so no later guest instruction runs and nothing is
/// flushed on the way out. `-9` without a machine handle, `-1` without the
/// right, `-22` for a code outside the range; it returns only to refuse.
pub const SYS_MACHINE_STOP: u64 = 37;
/// `machine_restart(handle)`: arms a restart. `handle` must name the
/// machine object with [`MACHINE_RIGHT_RESTART`]. Nothing happens at the
/// call: when the boot ends (init has exited and the kernel's end-of-boot
/// accounting passes) the kernel resets the machine instead of halting it.
/// An accounting failure still halts. Returns 0; arming twice is allowed.
pub const SYS_MACHINE_RESTART: u64 = 38;
/// `machine_recover(handle)`: an immediate whole-machine reset. `handle`
/// must name the machine object with [`MACHINE_RIGHT_RECOVER`]; no PID and
/// no boot mode is consulted. The kernel prints a census of the processes
/// and objects the reset abandons, then resets: there is no end-of-boot
/// accounting and no process drain or filesystem sync. Memory-owned
/// resources disappear at reset, and only previously committed storage has
/// its documented durability. `-9` without a machine handle, `-1` without
/// the right, each logged like the other machine refusals; it returns only
/// to refuse.
pub const SYS_MACHINE_RECOVER: u64 = 40;
/// `resource_census(address)`: one read-only snapshot of fixed kernel
/// occupancy. The five little-endian words are occupied process slots
/// (including Created/terminal), live handle entries, live pipe objects,
/// live cell objects, and tracked allocated physical 4 KiB frames. They
/// are instantaneous counts; monotonic PIDs and event totals are excluded.
pub const SYS_RESOURCE_CENSUS: u64 = 41;
pub const RESOURCE_CENSUS_BYTES: usize = 40;
/// `abi_version()`: returns [`crate::KERNEL_ABI`], the generation of this
/// syscall interface. No arguments (any passed are ignored), no handle, no
/// rights: it is a constant
/// compiled into the kernel, not an observation of any state, and it never
/// changes during a boot. A kernel older than this syscall answers `-38`
/// (`ERROR_NOT_IMPLEMENTED`), which a caller must treat as "not my
/// generation". This is the one number the platform's hand-copied syscall
/// table must equal; its runtime asks at start and refuses to run against
/// any other answer.
pub const SYS_ABI_VERSION: u64 = 42;
/// `block_read_many(handle, request, buffer)` and
/// `block_write_many(handle, request, buffer)`: one bounded transfer of
/// `1..=BLOCK_MAX_TRANSFER_SECTORS` consecutive sectors in one device
/// command. `request` points to a [`BlockTransfer`] record `{lba, sectors}`
/// of [`BLOCK_TRANSFER_BYTES`]; `buffer` is `sectors * BLOCK_SECTOR_BYTES`
/// bytes of the caller's memory, validated before the device is touched.
/// The answer covers the whole request: zero means the device completed
/// every sector; on an error nothing is copied out, and a failed write has
/// put some subset of its sectors on the device, an indeterminate effect
/// that only a read or a fresh scan resolves. With ATA PIO (one data phase
/// per sector, in order) and QEMU's NVMe model that subset is a leading
/// run; the NVMe specification leaves a failed command's range
/// indeterminate, so no caller may rely on a prefix. `-22`
/// for zero sectors, more than the bound, or a span past the device;
/// otherwise the `block_read`/`block_write` errors. A kernel older than
/// these calls answers `-38`. Completion means the device accepted the
/// sectors, not that they are durable: `block_flush` is still the only
/// barrier, and the rights are those of `block_read`/`block_write`.
///
/// A read may ask for more: up to [`BLOCK_MAX_READ_SECTORS`], still one
/// device command and still all or nothing for the caller. Whether a device
/// takes a read above `BLOCK_MAX_TRANSFER_SECTORS` depends on its backend
/// (ATA bus-master DMA and the RAM module do; one that moves data through
/// a single bounce page, or ATA PIO, does not): such a request, with a
/// valid buffer and a live handle, is refused with `-22` and no transfer
/// command is issued, as by a kernel older than the longer bound, and the
/// caller reads the span in `BLOCK_MAX_TRANSFER_SECTORS` requests instead. Writes keep the smaller
/// bound on every backend.
pub const SYS_BLOCK_READ_MANY: u64 = 43;
pub const SYS_BLOCK_WRITE_MANY: u64 = 44;
/// Read-only device identity and effect counts for a maintenance block handle.
pub const SYS_BLOCK_MAINTENANCE_INFO: u64 = 47;
pub const MAINTENANCE_INFO_BYTES: usize = 256;
/// Largest `block_write_many` request, and the largest `block_read_many`
/// request every backend takes: one 4 KiB page of sectors.
pub const BLOCK_MAX_TRANSFER_SECTORS: u64 = 8;
/// Largest `block_read_many` request a backend may take: 64 KiB, the span
/// of one contiguous file extent read in one command.
pub const BLOCK_MAX_READ_SECTORS: u64 = 128;
/// Size of the [`BlockTransfer`] record in userspace memory.
pub const BLOCK_TRANSFER_BYTES: usize = 16;

/// The `block_*_many` request record: `{lba: u64, sectors: u64}`, little
/// endian.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockTransfer {
    pub lba: u64,
    pub sectors: u64,
}

impl BlockTransfer {
    pub fn to_bytes(self) -> [u8; BLOCK_TRANSFER_BYTES] {
        let mut bytes = [0u8; BLOCK_TRANSFER_BYTES];
        bytes[..8].copy_from_slice(&self.lba.to_le_bytes());
        bytes[8..].copy_from_slice(&self.sectors.to_le_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8; BLOCK_TRANSFER_BYTES]) -> Self {
        let word = |offset: usize| {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[offset..offset + 8]);
            u64::from_le_bytes(raw)
        };
        Self {
            lba: word(0),
            sectors: word(8),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceCensus {
    pub processes: u64,
    pub handles: u64,
    pub pipes: u64,
    pub cells: u64,
    pub frames: u64,
}

impl ResourceCensus {
    pub fn to_bytes(self) -> [u8; RESOURCE_CENSUS_BYTES] {
        let mut bytes = [0u8; RESOURCE_CENSUS_BYTES];
        for (index, word) in [
            self.processes,
            self.handles,
            self.pipes,
            self.cells,
            self.frames,
        ]
        .iter()
        .enumerate()
        {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: [u8; RESOURCE_CENSUS_BYTES]) -> Self {
        let word = |index: usize| {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
            u64::from_le_bytes(raw)
        };
        Self::from_words([word(0), word(1), word(2), word(3), word(4)])
    }

    pub fn from_words(words: [u64; 5]) -> Self {
        Self {
            processes: words[0],
            handles: words[1],
            pipes: words[2],
            cells: words[3],
            frames: words[4],
        }
    }
}
/// Machine-object rights (object-local meanings of the generic bits): end
/// the machine now, abruptly, at a named point.
pub const MACHINE_RIGHT_STOP: u64 = RIGHT_KILL;
/// Machine-object right: restart the machine when this boot ends.
pub const MACHINE_RIGHT_RESTART: u64 = RIGHT_WRITE;
/// Machine-object right: reset the machine now, with no end-of-boot
/// accounting and no process drain ([`SYS_MACHINE_RECOVER`]).
pub const MACHINE_RIGHT_RECOVER: u64 = RIGHT_WAIT;

/// What `pipe_info` reports: four little-endian words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PipeInfo {
    /// Bytes a read would take now.
    pub available: u64,
    /// Bytes a write would place now.
    pub space: u64,
    /// Handles carrying the read right, in every process.
    pub readers: u64,
    /// Handles carrying the write right, in every process.
    pub writers: u64,
}

impl PipeInfo {
    pub fn to_bytes(self) -> [u8; PIPE_INFO_BYTES] {
        let mut bytes = [0u8; PIPE_INFO_BYTES];
        for (index, word) in [self.available, self.space, self.readers, self.writers]
            .into_iter()
            .enumerate()
        {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: [u8; PIPE_INFO_BYTES]) -> Self {
        let word = |index: usize| {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
            u64::from_le_bytes(raw)
        };
        Self {
            available: word(0),
            space: word(1),
            readers: word(2),
            writers: word(3),
        }
    }
}
/// `block_read`/`block_write` move exactly one sector; `block_read_many`/
/// `block_write_many` move up to [`BLOCK_MAX_TRANSFER_SECTORS`] of them.
pub const BLOCK_SECTOR_BYTES: usize = 512;
/// `block_info` stores `{sector_count, sector_bytes}` at the caller's address.
pub const BLOCK_INFO_BYTES: usize = 16;
/// `machine_stop` codes are bounded so QEMU's exit status stays
/// distinguishable from the ordinary success/failure statuses.
pub const STOP_CODE_MIN: u64 = 16;
pub const STOP_CODE_MAX: u64 = 63;
/// `transfer` reads `{address, length, timeout}` from this user record.
pub const TRANSFER_BYTES: usize = 24;
pub const TRANSFER_READ: u64 = 0;
pub const TRANSFER_WRITE: u64 = 1;
/// Pipe-only ready transfers; timeout must be zero. Empty/full returns
/// ERROR_AGAIN without a Waiting transition; EOF/EPIPE retain their meanings.
pub const TRANSFER_READ_POLL: u64 = 2;
pub const TRANSFER_WRITE_POLL: u64 = 3;
/// transfer(0, 0, TRANSFER_POLL_QUERY) negotiates pipe polling exactly.
pub const TRANSFER_POLL_QUERY: u64 = 4;
pub const TRANSFER_POLL_V1: i64 = 0x504f4c4c0001;

/// `spawn` flag (OR-ed into the program word above the index): the handed
/// over handle becomes the child's console instead of a separate handle.
pub const SPAWN_CONSOLE: u64 = 1 << 32;
/// `spawn` and `spawn_many_copy` flag: the child, and everything it could
/// start, has no spawn right. The right only narrows (docs/BROKER.md).
pub const SPAWN_NO_SPAWN: u64 = 1 << 33;
/// Opt-in parent-bound lifetime v1 with the initial eight-record account
/// envelope. A bound caller cannot reset its account with this flag; all
/// of its later children inherit even when the flag is absent.
pub const SPAWN_PARENT_BOUND_V1: u64 = 1 << 34;
/// Explicit origin for the registered constructor's account-aware root.
/// Only the new construction path accepts these; legacy spawn stays strict.
pub const SPAWN_FSD_ROOT_LOCAL: u64 = 1 << 35;
pub const SPAWN_FSD_ROOT_REMOTE: u64 = 1 << 36;
/// Construct-only policy: zero FSD receiver slots and no escrow lease.
pub const SPAWN_NO_FSD: u64 = 1 << 37;
/// Opt-in crash record (#231): if this child faults, the kernel keeps its
/// general-purpose registers for its original parent's `wait_crash_record`.
/// Accepted by `spawn`, `spawn_begin` and `spawn_construct`; every other
/// spawn call, and any kernel predating it, refuses it with ERROR_INVALID.
/// It protects nothing from the parent that sets it: it is narrow crash
/// diagnostics, not a debug right.
pub const SPAWN_CRASH_RECORD: u64 = 1 << 38;
/// Inherited crash record (#231): the child gets `SPAWN_CRASH_RECORD` iff
/// the caller's own flag is still set when the child is published. The
/// kernel reads the live flag under the same lock that adoption by init
/// clears it under, so capture never passes beyond a lost original parent
/// and never starts at a caller that lacks it. Accepted by the same calls as
/// `SPAWN_CRASH_RECORD`; asking for both is refused with ERROR_INVALID.
pub const SPAWN_CRASH_RECORD_INHERIT: u64 = 1 << 39;
/// `spawn_image` only: execute the image under the explicitly selected Linux
/// x86-64 personality and issue the parent its FOREIGN supervision right.
pub const SPAWN_LINUX: u64 = 1 << 40;
/// `spawn_many_copy` and `spawn_reserved_copy` only: the child may create
/// processes only by accounted construction. Legacy spawn and unaccounted
/// construction are refused to it for its whole life; accounted root
/// construction still requires it to be the registered root constructor.
/// This holds in every kernel build: the kernel refuses every legacy
/// process-creating syscall to the child (`spawn`, `spawn_many_copy`,
/// `spawn_image`, `spawn_reserved_copy`, staged spawn without construction,
/// and the private experiment spawns) with ERROR_RIGHTS at one entry gate.
/// Set by the parent before the child can run, never cleared; it narrows
/// and grants nothing. Every other spawn call, and any kernel predating it,
/// refuses the bit with ERROR_INVALID.
pub const SPAWN_ACCOUNTED_ONLY: u64 = 1 << 41;
/// CONSTRUCT-only record-version flag: append the process rights word. Without
/// it the request keeps its original four-word, 32-byte layout.
pub const SPAWN_CONSTRUCT_EXECUTE_MEMORY: u64 = 1 << 44;
/// CONSTRUCT image-kind flag for a supervised low-base declaration. Requires
/// an inherited account and exactly NO_FSD and NO_SPAWN alongside this bit.
pub const SPAWN_CONSTRUCT_DECLARED: u64 = 1 << 45;
pub const SPAWN_PROGRAM_MASK: u64 = (1 << 32) - 1;
/// Maximum number of handles copied by one `spawn_many_copy` operation.
/// This wire-vector bound is independent of per-process handle occupancy.
pub const MAX_SPAWN_HANDLES: usize = 64;
/// Per-process occupancy bound. Independent of the unchanged spawn vector.
pub const MAX_PROCESS_HANDLES: usize = 128;
/// Occupied process records, including retained terminal outcomes.
pub const MAX_PROCESS_SLOTS: usize = 64;
/// Size of one [`SpawnHandleCopy`] record in userspace memory.
pub const SPAWN_HANDLE_COPY_BYTES: usize = 24;
/// The copied handle replaces the child's default console. At most one
/// record in an operation may carry this flag.
pub const SPAWN_HANDLE_COPY_CONSOLE: u64 = 1;
/// This record is a spawn-time process-rights request, not a handle copy.
/// Its source is zero and its only right is RIGHT_EXECUTE_MEMORY. It produces
/// no child handle and does not occupy a position in the child's handle vector.
pub const SPAWN_HANDLE_COPY_PROCESS_RIGHTS: u64 = 2;

/// One explicitly copy-only handle transfer requested at spawn. The parent
/// keeps `source`; the child receives a distinct handle with `rights`.
/// Duplicate source entries are allowed and create distinct child handles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct SpawnHandleCopy {
    pub source: u64,
    pub rights: u64,
    pub flags: u64,
}

impl SpawnHandleCopy {
    pub const fn new(source: u64, rights: u64) -> Self {
        Self {
            source,
            rights,
            flags: 0,
        }
    }

    pub const fn console(source: u64, rights: u64) -> Self {
        Self {
            source,
            rights,
            flags: SPAWN_HANDLE_COPY_CONSOLE,
        }
    }

    /// Request run-time executable-memory authority for the child itself.
    pub const fn execute_memory() -> Self {
        Self {
            source: 0,
            rights: RIGHT_EXECUTE_MEMORY,
            flags: SPAWN_HANDLE_COPY_PROCESS_RIGHTS,
        }
    }

    pub const fn from_words(words: [u64; 3]) -> Self {
        Self {
            source: words[0],
            rights: words[1],
            flags: words[2],
        }
    }
}
/// What `spawn_image` reads at its first argument: the image's address and
/// length, then the address and count of [`SpawnHandleCopy`] records
/// exactly as `spawn_many_copy` takes them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct SpawnImageRequest {
    pub image: u64,
    pub image_bytes: u64,
    pub handles: u64,
    pub handle_count: u64,
}

impl SpawnImageRequest {
    pub const fn from_words(words: [u64; 4]) -> Self {
        Self {
            image: words[0],
            image_bytes: words[1],
            handles: words[2],
            handle_count: words[3],
        }
    }
}
/// `info` stores this record at the caller's supplied address.
pub const INFO_BYTES: usize = 32;
pub const INFO_STATE_LIVE: u64 = 1;
pub const INFO_STATE_TERMINAL: u64 = 2;
pub const INFO_STATE_WAITING: u64 = 3;

/// What `info` reports about a process: its own, or a child's by handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessInfo {
    pub pid: u64,
    pub parent: u64,
    pub program: u64,
    /// `INFO_STATE_LIVE`, `INFO_STATE_WAITING`, or `INFO_STATE_TERMINAL`
    /// (exited or faulted, not yet reaped).
    pub state: u64,
}

impl ProcessInfo {
    pub fn to_bytes(self) -> [u8; INFO_BYTES] {
        let mut bytes = [0u8; INFO_BYTES];
        for (index, word) in [self.pid, self.parent, self.program, self.state]
            .iter()
            .enumerate()
        {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
    pub fn from_words(words: [u64; 4]) -> Self {
        Self {
            pid: words[0],
            parent: words[1],
            program: words[2],
            state: words[3],
        }
    }
}
/// Largest pipe read/write or console-input transfer, in bytes.
/// Console output has a separate 256-byte limit in the kernel.
pub const MAX_TRANSFER: u64 = 1_024;

/// S16_LE stereo, 48 kHz. The active graphical writer grants submission.
pub const SYS_PCM_SUBMIT: u64 = 0x7fe1;
/// Check whether that same writer can use the boot's PCM device.
/// With a display permit and a zero second argument, selector 1 checks
/// device readiness and selector 2 returns the boot's HDA underrun count.
/// A backend without this count returns ERROR_NOT_IMPLEMENTED.
pub const SYS_PCM_READY: u64 = 0x7fe2;

/// Handle rights, as passed to `duplicate` and checked on every use.
pub const RIGHT_WRITE: u64 = 1;
pub const RIGHT_WAIT: u64 = 1 << 1;
pub const RIGHT_READ: u64 = 1 << 2;
pub const RIGHT_KILL: u64 = 1 << 3;
/// Read and answer one outstanding foreign syscall for this exact process.
pub const RIGHT_FOREIGN: u64 = 1 << 4;
// Bits 5-7 are the supervision rights in `declared_image`.
/// Allocated for granting a memory object onward. No operation checks it
/// yet and no object admits it, so no handle can carry it.
pub const RIGHT_GRANT: u64 = 1 << 8;
/// Spawn-time process authority to change runtime anonymous pages between
/// read-write and read-execute. It never propagates through a handle copy.
pub const RIGHT_EXECUTE_MEMORY: u64 = 1 << 9;
pub const FOREIGN_WIRE_VERSION: u64 = 1;
pub const PERSONALITY_NATIVE: u64 = 0;
pub const PERSONALITY_LINUX: u64 = 1;
pub const SYS_FOREIGN_READ: u64 = 68;
pub const SYS_FOREIGN_REPLY: u64 = 69;
/// Current-process saved thread pointer: query 0, set 1, read 2.
pub const SYS_THREAD_POINTER: u64 = 70;
pub const THREAD_POINTER_QUERY: u64 = 0;
pub const THREAD_POINTER_SET: u64 = 1;
pub const THREAD_POINTER_READ: u64 = 2;
pub const THREAD_POINTER_V1: i64 = 0x5450_5356_0001;
/// Supervised set: (child handle with bit 7, value, outstanding request id).
pub const SYS_SUPERVISED_THREAD_POINTER: u64 = 71;
/// Declared-image construction uses the same token ownership rules as spawn.
pub const SYS_SPAWN_DECLARED_BEGIN: u64 = 72;
pub const SYS_SPAWN_DECLARED_LOAD: u64 = 73;
pub const SYS_SPAWN_DECLARED_COMMIT: u64 = 74;
pub const SYS_SPAWN_DECLARED_ABORT: u64 = 75;
/// Supervised back/release: (child handle with bit 6, mutation record, request id).
/// One record names at most `declared_image::MAX_MUTATION_PAGES` (512) pages;
/// a larger one is `ERROR_INVALID` even with the private V1 version/probe.
/// Atomicity covers one record: a later chunk failure leaves earlier chunks
/// mapped. RELEASE retains backing history, so it cannot undo those chunks
/// for a whole-range retry. Only the failed chunk remains retryable.
pub const SYS_REGION_MUTATION: u64 = 76;
pub const SYS_SUPERVISED_MEMORY: u64 = 77;
pub const SUPERVISED_MEMORY_V1: u64 = 1;
pub const SUPERVISED_MEMORY_CHECK_WRITE_V1: u64 = 2;
pub const SUPERVISED_MEMORY_HEADER_BYTES: usize = 24;
pub const REGION_MUTATION_PROBE: u64 = 0x5245_4c52;
pub const REGION_MUTATION_MAP_FAIL_PROBE: u64 = 0x5246_4c52;
pub const SPAWN_DECLARED_IMAGE_PROBE: u64 = 0x4449_4d47;
pub const SPAWN_DECLARED_IMAGE_V1: i64 = 0x4449_4d47_0001;
pub const SPAWN_INITIAL_STACK_PROBE: u64 = 0x5354_4143;
pub const SPAWN_INITIAL_STACK_V1: i64 = 0x5354_4143_0001;
/// Test-build-only declared-allocation failure selection, never a production probe.
pub const SPAWN_DECLARED_ALLOCATION_FAIL_PROBE: u64 = 0x4641_494c;
/// `cell_read` stores `{version, value}` at the caller's supplied address.
pub const CELL_RECORD_BYTES: usize = 16;
/// Largest single `map` request, in pages.
pub const MAX_MAP_PAGES: u64 = 64;
pub const ERROR_RIGHTS: i64 = -1;
pub const ERROR_NOT_FOUND: i64 = -2;
/// The block device reported an error or did not answer in time.
pub const ERROR_IO: i64 = -5;
/// `spawn_image` refused the image itself: not an ELF64 x86-64 static
/// executable the loader accepts (bad header, truncated, a segment outside
/// the user image window, an entry point outside executable memory).
pub const ERROR_NOT_EXECUTABLE: i64 = -8;
pub const ERROR_BAD_HANDLE: i64 = -9;
pub const ERROR_NO_CHILD: i64 = -10;
pub const ERROR_AGAIN: i64 = -11;
pub const ERROR_NO_MEMORY: i64 = -12;
/// The caller lacks an authority the call needs that no handle right names.
/// A declared BEGIN returns it, and creates nothing, when the build reserves
/// frames for children and the caller holds no frame-admission authority.
pub const ERROR_NOT_ADMITTED: i64 = -13;
pub const ERROR_FAULT: i64 = -14;
/// The requested device is absent on this boot.
pub const ERROR_NO_DEVICE: i64 = -19;
pub const ERROR_INVALID: i64 = -22;
pub const ERROR_TOO_MANY_HANDLES: i64 = -24;
/// A write to a pipe that no handle can read from any more.
pub const ERROR_PIPE: i64 = -32;
pub const ERROR_NOT_IMPLEMENTED: i64 = -38;

/// Registry-reserved calls stay unimplemented until their owning change lands.
pub const fn reserved_syscall_result(number: u64) -> Option<i64> {
    match number {
        81 | 82 => Some(ERROR_NOT_IMPLEMENTED),
        _ => None,
    }
}

/// No further PID can be represented by the kernel's resource-owner field.
pub const ERROR_PID_EXHAUSTED: i64 = -75;
/// `nic_send` only: the transmit bound expired while the link had no
/// carrier, or a descriptor held that way has not completed and carrier is
/// still absent. The frame was not reported done; the NIC is not disabled
/// (`ERROR_IO` keeps meaning disabled). Linux's `ENETDOWN` value.
pub const ERROR_NO_CARRIER: i64 = -100;
/// A timed wait ended before the awaited event.
pub const ERROR_TIMEOUT: i64 = -110;
/// A conditional transition found the object past the expected version.
pub const ERROR_STALE: i64 = -116;
/// A submitted block write has an uncertain media outcome. Reconcile the
/// affected sectors before attempting another write.
pub const ERROR_BLOCK_WRITE_UNCERTAIN: i64 = -117;
pub const FRAME_RDI: usize = 10;
pub const FRAME_RSI: usize = 11;
pub const FRAME_RDX: usize = 12;
pub const FRAME_RAX: usize = 14;
pub const FRAME_RIP: usize = 15;

/// `wait` stores this 32-byte record at the caller's supplied address.
pub const OUTCOME_BYTES: usize = 32;
/// `wait_outcome_pc` stores this 40-byte record: the `wait` record, then
/// the PC (RIP / ELR_EL1 at the exception; for x86 traps 1, 3 and 4 the
/// instruction after the trap). Distinct from other 40-byte records.
pub const OUTCOME_PC_BYTES: usize = 40;
/// x86-64 crash registers: the saved user context in its existing order
/// (`FRAME_*`: the 15 GPRs, then RIP, CS, RFLAGS, RSP, SS).
pub const CRASH_REGS_X86_64_WORDS: usize = 20;
/// AArch64 crash registers: x0..x30, SP_EL0, ELR_EL1 (the PC), SPSR_EL1.
pub const CRASH_REGS_AARCH64_WORDS: usize = 34;
pub const CRASH_REGS_MAX_WORDS: usize = 34;
pub const CRASH_ARCH_X86_64: u64 = 1;
pub const CRASH_ARCH_AARCH64: u64 = 2;
pub const CRASH_RECORD_VERSION: u64 = 1;
/// `wait_crash_record` stores this 320-byte record: the 40-byte
/// `OUTCOME_PC_BYTES` record, the `CrashRegs` header, then
/// `CRASH_REGS_MAX_WORDS` register words (unused words zero).
pub const CRASH_RECORD_BYTES: usize = OUTCOME_PC_BYTES + 8 + CRASH_REGS_MAX_WORDS * 8;

/// A faulted child's general-purpose registers. Header: architecture in
/// bits 0..8, `CRASH_RECORD_VERSION` in 8..16, word count in 16..24. The
/// all-zero value is "no registers".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrashRegs {
    header: u64,
    words: [u64; CRASH_REGS_MAX_WORDS],
}

impl CrashRegs {
    pub const NONE: Self = Self {
        header: 0,
        words: [0; CRASH_REGS_MAX_WORDS],
    };
    const fn arch_words(arch: u64) -> Option<usize> {
        match arch {
            CRASH_ARCH_X86_64 => Some(CRASH_REGS_X86_64_WORDS),
            CRASH_ARCH_AARCH64 => Some(CRASH_REGS_AARCH64_WORDS),
            _ => None,
        }
    }
    /// Registers for `arch`, exactly its word count.
    pub fn new(arch: u64, registers: &[u64]) -> Option<Self> {
        if Self::arch_words(arch)? != registers.len() {
            return None;
        }
        let mut words = [0; CRASH_REGS_MAX_WORDS];
        words[..registers.len()].copy_from_slice(registers);
        Some(Self {
            header: arch | CRASH_RECORD_VERSION << 8 | (registers.len() as u64) << 16,
            words,
        })
    }
    /// The canonical value for a header and its words: `None` for an unknown
    /// architecture or version, a count that is not the architecture's, a
    /// nonzero word past the count, or words without a header.
    pub fn from_words(header: u64, words: [u64; CRASH_REGS_MAX_WORDS]) -> Option<Self> {
        if header == 0 {
            return words.iter().all(|&word| word == 0).then_some(Self::NONE);
        }
        let count = (header >> 16) as usize;
        if header >> 24 != 0
            || (header >> 8) & 0xff != CRASH_RECORD_VERSION
            || Self::arch_words(header & 0xff) != Some(count)
            || words[count..].iter().any(|&word| word != 0)
        {
            return None;
        }
        Some(Self { header, words })
    }
    pub const fn header(&self) -> u64 {
        self.header
    }
    pub const fn is_none(&self) -> bool {
        self.header == 0
    }
    pub fn arch(&self) -> u64 {
        self.header & 0xff
    }
    /// The registers, in the architecture's order; empty for `NONE`.
    pub fn registers(&self) -> &[u64] {
        &self.words[..(self.header >> 16) as usize & 0xff]
    }
}
pub const OUTCOME_EXITED: u64 = 1;
pub const OUTCOME_FAULTED: u64 = 2;
pub const OUTCOME_KILLED: u64 = 3;

/// Terminal result of one process, as reported to whoever reaps it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Exited(i32),
    /// Architecture-native exception identity, fault address (CR2/FAR for
    /// memory faults, otherwise the instruction), and native error/syndrome.
    Faulted {
        vector: u64,
        address: u64,
        error: u64,
    },
    /// Ended by its parent's `kill`.
    Killed,
}

/// x86 exception vectors. AArch64 records native exception classes instead;
/// the shared disposition is Faulted, not a promise of equal native metadata.
pub const VECTOR_DIVIDE_ERROR: u64 = 0;
pub const VECTOR_INVALID_OPCODE: u64 = 6;
pub const VECTOR_GENERAL_PROTECTION: u64 = 13;
pub const VECTOR_PAGE_FAULT: u64 = 14;
/// #XM: an unmasked SSE floating-point exception (CR4.OSXMMEXCPT is set).
pub const VECTOR_SIMD_ERROR: u64 = 19;

impl Outcome {
    /// Decodes the record `wait` wrote; `None` for an unknown kind.
    pub fn from_words(words: [u64; 4]) -> Option<Self> {
        match words[0] {
            OUTCOME_EXITED => Some(Self::Exited(words[1] as i32)),
            OUTCOME_FAULTED => Some(Self::Faulted {
                vector: words[1],
                address: words[2],
                error: words[3],
            }),
            OUTCOME_KILLED => Some(Self::Killed),
            _ => None,
        }
    }
    /// Little-endian words: kind, status or vector, fault address, error code.
    pub fn to_bytes(self) -> [u8; OUTCOME_BYTES] {
        let words: [u64; 4] = match self {
            Self::Exited(status) => [OUTCOME_EXITED, status as i64 as u64, 0, 0],
            Self::Faulted {
                vector,
                address,
                error,
            } => [OUTCOME_FAULTED, vector, address, error],
            Self::Killed => [OUTCOME_KILLED, 0, 0, 0],
        };
        let mut bytes = [0u8; OUTCOME_BYTES];
        for (index, word) in words.iter().enumerate() {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
    /// The `wait_outcome_pc` record: `to_bytes`, then `pc` for a fault and
    /// zero otherwise.
    pub fn to_pc_bytes(self, pc: u64) -> [u8; OUTCOME_PC_BYTES] {
        let mut bytes = [0u8; OUTCOME_PC_BYTES];
        bytes[..OUTCOME_BYTES].copy_from_slice(&self.to_bytes());
        if matches!(self, Self::Faulted { .. }) {
            bytes[OUTCOME_BYTES..].copy_from_slice(&pc.to_le_bytes());
        }
        bytes
    }
    /// The `wait_crash_record` record: `to_pc_bytes`, then `regs` for a fault
    /// and zeros otherwise. The register section follows the outcome, not
    /// the caller: a record that is not a fault carries none.
    pub fn to_crash_bytes(self, pc: u64, regs: &CrashRegs) -> [u8; CRASH_RECORD_BYTES] {
        let mut bytes = [0u8; CRASH_RECORD_BYTES];
        bytes[..OUTCOME_PC_BYTES].copy_from_slice(&self.to_pc_bytes(pc));
        if matches!(self, Self::Faulted { .. }) {
            let words = core::iter::once(regs.header).chain(regs.words);
            for (index, word) in words.enumerate() {
                let at = OUTCOME_PC_BYTES + index * 8;
                bytes[at..at + 8].copy_from_slice(&word.to_le_bytes());
            }
        }
        bytes
    }
    /// Decodes the record `wait_crash_record` wrote. `None` for an unknown
    /// kind, a PC or registers on an outcome that is not a fault, or a
    /// register section that is not canonical.
    pub fn from_crash_words(
        words: [u64; CRASH_RECORD_BYTES / 8],
    ) -> Option<(Self, u64, CrashRegs)> {
        let (outcome, pc) =
            Self::from_pc_words([words[0], words[1], words[2], words[3], words[4]])?;
        let regs = CrashRegs::from_words(words[5], core::array::from_fn(|i| words[6 + i]))?;
        if !matches!(outcome, Self::Faulted { .. }) && !regs.is_none() {
            return None;
        }
        Some((outcome, pc, regs))
    }
    /// Decodes the record `wait_outcome_pc` wrote: the outcome and its PC.
    /// `None` for an unknown kind, or a PC on an outcome that is not a fault.
    pub fn from_pc_words(words: [u64; 5]) -> Option<(Self, u64)> {
        let outcome = Self::from_words([words[0], words[1], words[2], words[3]])?;
        match outcome {
            Self::Faulted { .. } => Some((outcome, words[4])),
            _ if words[4] == 0 => Some((outcome, 0)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label_record(len: u64, body: &[u8]) -> [u8; SPAWN_DISPLAY_LABEL_RECORD_BYTES] {
        let mut raw = [0; SPAWN_DISPLAY_LABEL_RECORD_BYTES];
        raw[..8].copy_from_slice(&len.to_le_bytes());
        raw[8..8 + body.len()].copy_from_slice(body);
        raw
    }

    #[test]
    fn display_label_accepts_only_the_canonical_record() {
        let ok = DisplayLabel::parse(&label_record(9, b"cc1-fe-o0")).unwrap();
        assert_eq!(ok.as_bytes(), b"cc1-fe-o0");
        assert_eq!(ok.words()[0], 9);
        assert_eq!(&ok.words()[1].to_le_bytes(), b"cc1-fe-o");
        assert_eq!(ok.words()[2], u64::from(b'0'));
        let full = [b'a'; 32];
        assert_eq!(
            DisplayLabel::parse(&label_record(32, &full))
                .unwrap()
                .as_bytes(),
            &full
        );
        for name in [b"A.z_9+-".as_slice(), b"make", b"test"] {
            assert!(DisplayLabel::parse(&label_record(name.len() as u64, name)).is_some());
        }
        // Length 0, 33 and a huge length.
        assert_eq!(DisplayLabel::parse(&label_record(0, b"")), None);
        assert_eq!(DisplayLabel::parse(&label_record(33, &full)), None);
        assert_eq!(DisplayLabel::parse(&label_record(u64::MAX, &full)), None);
        // Each disallowed byte class: NUL, control, space, '=', '/', high bit.
        for bad in [0u8, b'\n', 0x1b, b' ', b'=', b'/', 0x7f, 0x80, 0xff] {
            assert_eq!(
                DisplayLabel::parse(&label_record(3, &[b'a', bad, b'b'])),
                None,
                "byte {bad:#x}"
            );
        }
        // Nonzero padding after the length.
        let mut padded = label_record(4, b"make");
        padded[8 + 4] = b'x';
        assert_eq!(DisplayLabel::parse(&padded), None);
        padded[8 + 4] = 0;
        padded[39] = 1;
        assert_eq!(DisplayLabel::parse(&padded), None);
        assert_eq!(DisplayLabel::NONE.as_bytes(), b"");
        assert_eq!(DisplayLabel::NONE.words(), [0; 5]);
    }

    #[test]
    fn pipe_transfer_limit_matches_existing_ring_capacity() {
        assert_eq!(MAX_TRANSFER, 1_024);
    }

    #[test]
    fn resource_census_matches_cross_repository_vector() {
        // The platform runtime decodes the same 40-byte vector from its
        // matching resource-census.vector. Qualification compares the two
        // files byte-for-byte before using the paired kernel and userspace.
        assert_eq!(SYS_RESOURCE_CENSUS, 41);
        let record = ResourceCensus {
            processes: 0x0102_0304_0506_0708,
            handles: 0x1112_1314_1516_1718,
            pipes: 0x2122_2324_2526_2728,
            cells: 0x3132_3334_3536_3738,
            frames: 0x4142_4344_4546_4748,
        };
        let encoded = record.to_bytes();
        let hex = include_str!("../resource-census.vector").trim().as_bytes();
        assert_eq!(hex.len(), RESOURCE_CENSUS_BYTES * 2);
        for (index, byte) in encoded.iter().enumerate() {
            let pair = &hex[index * 2..index * 2 + 2];
            let expected = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
            assert_eq!(*byte, expected, "byte {index}");
        }
        assert_eq!(ResourceCensus::from_bytes(encoded), record);
    }

    #[test]
    fn kernel_abi_generation_requires_staged_spawn() {
        // The platform's `absd-release` crate carries the same value and its
        // runtime refuses to start (status 103) when the kernel answers
        // anything else; change both together or not at all.
        assert_eq!(crate::KERNEL_ABI, 2);
        assert_eq!(SYS_WAIT_READABLE, 0x7fa8);
        assert_eq!(SYS_KEYBOARD_CONTROL, 0x7fa9);
        assert_eq!(SYS_WAIT_OUTCOME_PC, 0x7faa);
        assert_eq!((OUTCOME_BYTES, OUTCOME_PC_BYTES), (32, 40));
        assert_eq!(SYS_WAIT_CRASH_RECORD, 0x7fab);
        assert_eq!(CRASH_RECORD_BYTES, 320);
        assert_eq!(
            (CRASH_REGS_X86_64_WORDS, CRASH_REGS_AARCH64_WORDS),
            (20, 34)
        );
        assert_eq!(SPAWN_CRASH_RECORD, 1 << 38);
        assert_eq!(SPAWN_CRASH_RECORD_V1, 0x4352_5348_0001);
        assert_eq!(SPAWN_CRASH_RECORD_INHERIT, 1 << 39);
        assert_eq!(SPAWN_CRASH_RECORD_INHERIT_V1, 0x4352_5349_0001);
        assert_eq!(SPAWN_CRASH_RECORD_INHERIT & SPAWN_PROGRAM_MASK, 0);
        assert_eq!(SPAWN_ACCOUNTED_ONLY, 1 << 41);
        assert_eq!(SPAWN_ACCOUNTED_ONLY & SPAWN_PROGRAM_MASK, 0);
        let execute = SpawnHandleCopy::execute_memory();
        assert_eq!(execute.source, 0);
        assert_eq!(execute.rights, RIGHT_EXECUTE_MEMORY);
        assert_eq!(execute.flags, SPAWN_HANDLE_COPY_PROCESS_RIGHTS);
        assert_eq!(SPAWN_HANDLE_COPY_PROCESS_RIGHTS, 2);
        assert_eq!(SPAWN_EXECUTE_MEMORY_PROBE, 0x4558_4543);
        assert_eq!(SPAWN_EXECUTE_MEMORY_V1, 0x4558_4543_0001);
        assert_eq!(
            [
                KEYBOARD_OPEN_ADMIN,
                KEYBOARD_DESIGNATE_SELF,
                KEYBOARD_CLAIM,
                KEYBOARD_REVOKE
            ],
            [0, 1, 3, 4]
        );
        assert_eq!(WAIT_READABLE_MAX, 11);
        assert_eq!(WAIT_READABLE_POLL, u64::MAX);
    }

    #[test]
    fn execute_memory_construct_uses_allocated_spawn_flag() {
        assert_eq!(SPAWN_CONSTRUCT_EXECUTE_MEMORY, 1 << 44);
        assert_eq!(SPAWN_CONSTRUCT_EXECUTE_MEMORY & (1 << 43), 0);
    }

    #[test]
    fn runtime_protect_does_not_claim_reserved_syscalls() {
        assert_eq!(SYS_PROTECT, 83);
        for number in [81, 82] {
            assert_eq!(reserved_syscall_result(number), Some(ERROR_NOT_IMPLEMENTED));
        }
        assert_eq!(reserved_syscall_result(SYS_PROTECT), None);
    }

    #[test]
    fn public_numbers_and_errors_are_stable() {
        assert_eq!(
            [
                SYS_WRITE,
                SYS_YIELD,
                SYS_EXIT,
                SYS_GETPID,
                SYS_SPAWN,
                SYS_WAIT,
                SYS_MAP,
                SYS_UNMAP,
                SYS_CLOSE,
                SYS_CELL_CREATE,
                SYS_CELL_READ,
                SYS_CELL_TRANSITION,
                SYS_DUPLICATE,
                SYS_CELL_WAIT,
                SYS_READ,
                SYS_PIPE_CREATE,
                SYS_TIME,
                SYS_SLEEP,
                SYS_INFO,
                SYS_KILL,
                SYS_TRANSFER,
                SYS_SPAWN_MANY_COPY,
                SYS_BLOCK_INFO,
                SYS_BLOCK_READ,
                SYS_BLOCK_WRITE,
                SYS_BLOCK_FLUSH,
                SYS_BOOT_ID,
                SYS_WALL_CLOCK,
                SYS_SPAWN_IMAGE,
                SYS_FRAME_STATS,
                SYS_PIPE_INFO,
                SYS_MACHINE_STOP,
                SYS_MACHINE_RESTART,
                SYS_MACHINE_RECOVER,
                SYS_RESOURCE_CENSUS,
                SYS_ABI_VERSION,
                SYS_BLOCK_READ_MANY,
                SYS_BLOCK_WRITE_MANY,
                SYS_FRAME_ADMIT_SELF,
                SYS_SPAWN_RESERVED_COPY,
                SYS_BLOCK_MAINTENANCE_INFO,
                SYS_SPAWN_BEGIN,
                SYS_SPAWN_LOAD,
                SYS_SPAWN_COMMIT,
                SYS_SPAWN_ABORT
            ],
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 24,
                25, 26, 27, 29, 30, 31, 35, 36, 37, 38, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
                51
            ]
        );
        assert_eq!(SYS_PROTECT, 83);
        assert_eq!(
            [
                ERROR_RIGHTS,
                ERROR_NOT_FOUND,
                ERROR_IO,
                ERROR_NOT_EXECUTABLE,
                ERROR_BAD_HANDLE,
                ERROR_NO_CHILD,
                ERROR_AGAIN,
                ERROR_NO_MEMORY,
                ERROR_FAULT,
                ERROR_INVALID,
                ERROR_TOO_MANY_HANDLES,
                ERROR_PIPE,
                ERROR_NOT_IMPLEMENTED,
                ERROR_PID_EXHAUSTED,
                ERROR_NO_CARRIER,
                ERROR_TIMEOUT,
                ERROR_STALE
            ],
            [
                -1, -2, -5, -8, -9, -10, -11, -12, -14, -22, -24, -32, -38, -75, -100, -110, -116
            ]
        );
    }

    #[test]
    fn pc_records_extend_the_wait_record_by_one_word() {
        let fault = Outcome::Faulted {
            vector: 14,
            address: 0x100_0000_0010,
            error: 6,
        };
        let bytes = fault.to_pc_bytes(0x40_1a2b);
        assert_eq!(&bytes[..OUTCOME_BYTES], &fault.to_bytes());
        assert_eq!(&bytes[OUTCOME_BYTES..], &0x40_1a2bu64.to_le_bytes());
        let words: [u64; 5] = core::array::from_fn(|i| {
            u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap())
        });
        assert_eq!(Outcome::from_pc_words(words), Some((fault, 0x40_1a2b)));
        // A PC exists only for a fault; anything else carries zero.
        for other in [Outcome::Exited(3), Outcome::Killed] {
            let bytes = other.to_pc_bytes(0x40_1a2b);
            assert_eq!(&bytes[..OUTCOME_BYTES], &other.to_bytes());
            assert_eq!(&bytes[OUTCOME_BYTES..], &[0u8; 8]);
            assert_eq!(
                Outcome::from_pc_words([3, 0, 0, 0, 0]),
                Some((Outcome::Killed, 0))
            );
        }
        assert_eq!(Outcome::from_pc_words([1, 3, 0, 0, 0x40_1a2b]), None);
        assert_eq!(Outcome::from_pc_words([9, 0, 0, 0, 0]), None);
    }

    #[test]
    fn crash_request_splits_both_flags_and_refuses_both_at_once() {
        let other = SPAWN_NO_SPAWN | 7;
        assert_eq!(CrashRequest::split(other), Ok((other, CrashRequest::Off)));
        assert_eq!(
            CrashRequest::split(other | SPAWN_CRASH_RECORD),
            Ok((other, CrashRequest::On))
        );
        assert_eq!(
            CrashRequest::split(other | SPAWN_CRASH_RECORD_INHERIT),
            Ok((other, CrashRequest::Inherit))
        );
        assert_eq!(
            CrashRequest::split(SPAWN_CRASH_RECORD | SPAWN_CRASH_RECORD_INHERIT),
            Err(ERROR_INVALID)
        );
        // Inherit never sets capture on its own; Off never inherits it.
        for live in [false, true] {
            assert_eq!(CrashRequest::Inherit.resolve(live), live);
            assert!(!CrashRequest::Off.resolve(live));
            assert!(CrashRequest::On.resolve(live));
        }
    }

    #[test]
    fn crash_records_carry_registers_only_for_a_fault() {
        let fault = Outcome::Faulted {
            vector: 6,
            address: 0x40_1000,
            error: 0,
        };
        let x86: [u64; CRASH_REGS_X86_64_WORDS] = core::array::from_fn(|i| 0x1100 + i as u64);
        let regs = CrashRegs::new(CRASH_ARCH_X86_64, &x86).unwrap();
        assert_eq!(regs.header(), 1 | 1 << 8 | 20 << 16);
        assert_eq!(regs.registers(), &x86);
        let bytes = fault.to_crash_bytes(0x40_1000, &regs);
        assert_eq!(&bytes[..OUTCOME_PC_BYTES], &fault.to_pc_bytes(0x40_1000));
        let words: [u64; CRASH_RECORD_BYTES / 8] = core::array::from_fn(|i| {
            u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap())
        });
        assert_eq!(words[5], regs.header());
        assert_eq!(&words[6..26], &x86);
        assert!(words[26..].iter().all(|&word| word == 0));
        assert_eq!(
            Outcome::from_crash_words(words),
            Some((fault, 0x40_1000, regs))
        );
        let arm: [u64; CRASH_REGS_AARCH64_WORDS] = core::array::from_fn(|i| 0xa000 + i as u64);
        let arm = CrashRegs::new(CRASH_ARCH_AARCH64, &arm).unwrap();
        let words: [u64; CRASH_RECORD_BYTES / 8] = {
            let b = fault.to_crash_bytes(1, &arm);
            core::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()))
        };
        assert_eq!(Outcome::from_crash_words(words), Some((fault, 1, arm)));
        // The encoder gate: whatever the slot holds, a non-fault has none.
        for other in [Outcome::Exited(0), Outcome::Killed] {
            let bytes = other.to_crash_bytes(0x40_1000, &regs);
            assert_eq!(&bytes[..OUTCOME_BYTES], &other.to_bytes());
            assert!(bytes[OUTCOME_BYTES..].iter().all(|&byte| byte == 0));
        }
        // A fault without a crash record: header and registers zero.
        let none = fault.to_crash_bytes(7, &CrashRegs::NONE);
        assert!(none[OUTCOME_PC_BYTES..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn crash_registers_are_canonical_or_refused() {
        assert_eq!(CrashRegs::new(CRASH_ARCH_X86_64, &[0; 19]), None);
        assert_eq!(CrashRegs::new(CRASH_ARCH_AARCH64, &[0; 20]), None);
        assert_eq!(CrashRegs::new(3, &[0; 20]), None);
        let mut words = [0u64; CRASH_REGS_MAX_WORDS];
        assert_eq!(CrashRegs::from_words(0, words), Some(CrashRegs::NONE));
        words[0] = 1;
        assert_eq!(CrashRegs::from_words(0, words), None);
        let x86 = 1 | 1 << 8 | 20 << 16;
        assert!(CrashRegs::from_words(x86, words).is_some());
        words[20] = 1;
        assert_eq!(CrashRegs::from_words(x86, words), None);
        words[20] = 0;
        for bad in [
            1 | 2 << 8 | 20 << 16,
            1 | 1 << 8 | 34 << 16,
            2 | 1 << 8 | 20 << 16,
            x86 | 1 << 24,
        ] {
            assert_eq!(CrashRegs::from_words(bad, words), None, "{bad:#x}");
        }
        // Registers on a record that is not a fault are refused.
        let mut record = [0u64; CRASH_RECORD_BYTES / 8];
        record[0] = OUTCOME_KILLED;
        assert_eq!(
            Outcome::from_crash_words(record),
            Some((Outcome::Killed, 0, CrashRegs::NONE))
        );
        record[5] = x86;
        assert_eq!(Outcome::from_crash_words(record), None);
    }

    #[test]
    fn outcome_records_encode_kind_status_and_fault_words() {
        let exited = Outcome::Exited(-7).to_bytes();
        assert_eq!(&exited[..8], &1u64.to_le_bytes());
        assert_eq!(&exited[8..16], &(-7i64 as u64).to_le_bytes());
        assert_eq!(&exited[16..], &[0u8; 16]);
        let faulted = Outcome::Faulted {
            vector: 14,
            address: 0x10_0000,
            error: 7,
        }
        .to_bytes();
        assert_eq!(&faulted[..8], &2u64.to_le_bytes());
        assert_eq!(&faulted[8..16], &14u64.to_le_bytes());
        assert_eq!(&faulted[16..24], &0x10_0000u64.to_le_bytes());
        assert_eq!(&faulted[24..], &7u64.to_le_bytes());
    }

    #[test]
    fn info_records_round_trip_through_words() {
        let info = ProcessInfo {
            pid: 7,
            parent: 1,
            program: 16,
            state: INFO_STATE_LIVE,
        };
        let bytes = info.to_bytes();
        let mut words = [0u64; 4];
        for (index, word) in words.iter_mut().enumerate() {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
            *word = u64::from_le_bytes(raw);
        }
        assert_eq!(ProcessInfo::from_words(words), info);
    }

    #[test]
    fn spawn_copy_records_are_fixed_size_and_preserve_ordered_fields() {
        assert_eq!(
            [RIGHT_WRITE, RIGHT_WAIT, RIGHT_READ, RIGHT_KILL],
            [1, 2, 4, 8]
        );
        assert_eq!(
            core::mem::size_of::<SpawnHandleCopy>(),
            SPAWN_HANDLE_COPY_BYTES
        );
        assert_eq!(
            SpawnHandleCopy::from_words([7, RIGHT_READ, SPAWN_HANDLE_COPY_CONSOLE]),
            SpawnHandleCopy::console(7, RIGHT_READ)
        );
        assert_eq!(SpawnHandleCopy::new(9, RIGHT_WRITE).flags, 0);
    }

    #[test]
    fn pipe_info_records_round_trip() {
        let info = PipeInfo {
            available: 3,
            space: 1021,
            readers: 1,
            writers: 2,
        };
        let bytes = info.to_bytes();
        assert_eq!(&bytes[..8], &3u64.to_le_bytes());
        assert_eq!(&bytes[24..], &2u64.to_le_bytes());
        assert_eq!(PipeInfo::from_bytes(bytes), info);
    }

    #[test]
    fn outcome_records_round_trip_through_words() {
        for outcome in [
            Outcome::Exited(7),
            Outcome::Exited(-1),
            Outcome::Killed,
            Outcome::Faulted {
                vector: 6,
                address: 0x10_0000,
                error: 7,
            },
        ] {
            let bytes = outcome.to_bytes();
            let mut words = [0u64; 4];
            for (index, word) in words.iter_mut().enumerate() {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
                *word = u64::from_le_bytes(raw);
            }
            assert_eq!(Outcome::from_words(words), Some(outcome));
        }
        assert_eq!(Outcome::from_words([9, 0, 0, 0]), None);
    }
}

/// Fixed PID-owned frame admission, available only to bootstrap init before READY.
pub const SYS_FRAME_ADMIT_SELF: u64 = 45;
pub const SYS_SPAWN_RESERVED_COPY: u64 = 46;
// The #115 builder profile doubles the numeric range so a served image with
// its 384 MiB heap stays admissible; wire encoding is unchanged and it is not
// a supported ABI. The default definition stays last: it is the pairing value
// scripts/check-frame-admission.py compares with abi/frame-admission-v0.toml.
#[cfg(feature = "builder-profile")]
pub const MAX_FRAME_ADMISSION_FRAMES: u64 = 131072;
#[cfg(not(feature = "builder-profile"))]
pub const MAX_FRAME_ADMISSION_FRAMES: u64 = 65536;
pub const SPAWN_RESERVED_REQUEST_BYTES: usize = 32;
pub const SPAWN_RESERVED_PROGRAM_OFFSET: usize = 0;
pub const SPAWN_RESERVED_COPIES_OFFSET: usize = 8;
pub const SPAWN_RESERVED_COUNT_OFFSET: usize = 16;
pub const SPAWN_RESERVED_TOTAL_OFFSET: usize = 24;

/// Explicit little-endian wire record, independent of Rust layout/alignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpawnReservedRequest {
    pub program_and_flags: u64,
    pub copies_address: u64,
    pub copies_count: u64,
    pub total_frames: u64,
}
impl SpawnReservedRequest {
    pub fn to_bytes(self) -> [u8; SPAWN_RESERVED_REQUEST_BYTES] {
        let mut bytes = [0; SPAWN_RESERVED_REQUEST_BYTES];
        for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip([
            self.program_and_flags,
            self.copies_address,
            self.copies_count,
            self.total_frames,
        ]) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
    pub fn from_bytes(bytes: &[u8; SPAWN_RESERVED_REQUEST_BYTES]) -> Self {
        let mut words = [0; 4];
        for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<8>().0.iter()) {
            *word = u64::from_le_bytes(*chunk);
        }
        Self {
            program_and_flags: words[0],
            copies_address: words[1],
            copies_count: words[2],
            total_frames: words[3],
        }
    }
}
#[cfg(test)]
mod frame_wire_tests {
    use super::*;
    #[test]
    fn reserved_request_is_four_little_endian_words() {
        let raw = core::array::from_fn(|i| i as u8);
        let request = SpawnReservedRequest::from_bytes(&raw);
        assert_eq!(request.program_and_flags, 0x0706050403020100);
        assert_eq!(request.copies_address, 0x0f0e0d0c0b0a0908);
        assert_eq!(request.copies_count, 0x1716151413121110);
        assert_eq!(request.total_frames, 0x1f1e1d1c1b1a1918);
        assert_eq!(request.to_bytes(), raw);
        assert_eq!(
            [
                SYS_FRAME_ADMIT_SELF,
                SYS_SPAWN_RESERVED_COPY,
                MAX_FRAME_ADMISSION_FRAMES
            ],
            [
                45,
                46,
                if cfg!(feature = "builder-profile") {
                    131072
                } else {
                    65536
                }
            ]
        );
    }
}

#[cfg(test)]
mod kill_mode_tests {
    use super::*;
    #[test]
    fn end_intent_requires_exact_negotiated_mode() {
        assert_eq!(KillMode::decode(0, 0), Ok(KillMode::Synchronous));
        assert_eq!(KillMode::decode(1, 0), Ok(KillMode::EndIntent));
        assert_eq!(KillMode::decode(2, 0), Ok(KillMode::Query));
        for mode in [3, u64::MAX] {
            assert_eq!(KillMode::decode(mode, 0), Err(ERROR_INVALID));
        }
        for mode in [0, 1, 2] {
            assert_eq!(KillMode::decode(mode, 1), Err(ERROR_INVALID));
        }
        const { assert!(KILL_END_INTENT_V1 > 0) };
        assert_eq!(KILL_END_INTENT_V1, 0x4b494c4c0001);
    }
}
