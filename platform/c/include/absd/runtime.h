/* ABSD runtime hooks reachable from C. Generated-equivalent: every
   prototype and constant below is checked against the runtime/src Rust
   sources by scripts/check-c-headers.py; edit the Rust first, then this file. */
#ifndef ABSD_RUNTIME_H
#define ABSD_RUNTIME_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#ifndef _Noreturn
#define _Noreturn [[noreturn]]
#endif
extern "C" {
#endif

/* Memory (runtime/src/lib.rs). Sized: dealloc needs the same size and align. */
unsigned char *__absd_std_alloc(size_t size, size_t align);
void __absd_std_dealloc(unsigned char *ptr, size_t size, size_t align);
unsigned char *__absd_std_realloc(unsigned char *ptr, size_t old_size, size_t align, size_t new_size);

/* Process and stdio (runtime/src/lib.rs). Stdio moves at most 256 bytes per call. */
ptrdiff_t __absd_std_read(unsigned char *bytes, size_t length);
ptrdiff_t __absd_std_write(const unsigned char *bytes, size_t length);
ptrdiff_t __absd_std_stderr_write(const unsigned char *bytes, size_t length);
uint32_t __absd_std_getpid(void);
#ifdef __cplusplus
[[noreturn]]
#else
_Noreturn
#endif
void __absd_std_exit(int32_t code);
const size_t (*__absd_std_environ(size_t *count))[2];
uint64_t __absd_std_ticks(void);
int64_t __absd_std_wall_clock_seconds(void);

/* Fallible RDRAND bridge (runtime/src/random.rs). For nonzero length, bytes
   must name an initialized, exclusively mutable buffer of that length.
   Zero length succeeds without dereferencing bytes (which may be NULL).
   Returns 0 only after filling the whole buffer; -1 may leave a partial fill.
   This hook returns on failure; only Rust std's infallible adapter exits. */
int32_t __absd_std_random_fill(unsigned char *bytes, size_t length);
/* A nonzero result invalidates the whole destination. */
int32_t __absd_random_fill(unsigned char *bytes, size_t length);

/* Working directory (runtime/src/cwd.rs). */
ptrdiff_t __absd_std_getcwd(unsigned char *out, size_t capacity);
int64_t __absd_std_chdir(const unsigned char *path, size_t length);

/* Files (runtime/src/storage.rs). Paths are byte strings with lengths, not
   NUL-terminated. Handles are the runtime's, never descriptors. Results:
   non-negative, or a negative Linux-numbered errno. */
#define ABSD_FS_READ        1u
#define ABSD_FS_WRITE       2u
#define ABSD_FS_CREATE      8u
#define ABSD_FS_CREATE_NEW 16u
#define ABSD_FS_TRUNCATE   32u

struct absd_raw_attr {           /* RawAttr V1: fixed 40-byte layout */
    uint32_t kind;               /* 1 file, 2 directory; 0 unknown (readdir entry only) */
    uint32_t readonly;
    uint64_t size;
    uint64_t filesystem;
    uint64_t serial;
    uint64_t links;
};

/* Internal platform V2. Existing C-kit consumers keep V1 above and below.
   A V2 hook writes 48 bytes; never pass a V1 buffer to one. */
struct absd_raw_attr_v2 {
    uint32_t kind;
    uint32_t readonly;
    uint64_t size;
    uint64_t filesystem;
    uint64_t serial;
    uint64_t links;
    uint64_t mtime;             /* whole UTC Unix seconds; 0 unknown */
};
int64_t __absd_std_fs_fstat_v2(uint64_t handle, struct absd_raw_attr_v2 *out);
int64_t __absd_std_fs_stat_v2(const unsigned char *path, size_t length, struct absd_raw_attr_v2 *out);
ptrdiff_t __absd_std_fs_readdir_v2(const unsigned char *path, size_t length, uint64_t index,
                                   unsigned char *name, size_t capacity, struct absd_raw_attr_v2 *out);

int64_t __absd_std_fs_open(const unsigned char *path, size_t length, uint32_t flags);
int64_t __absd_std_fs_close(uint64_t handle);
ptrdiff_t __absd_std_fs_read_at(uint64_t handle, uint64_t offset, unsigned char *bytes, size_t length);
ptrdiff_t __absd_std_fs_write_at(uint64_t handle, uint64_t offset, const unsigned char *bytes, size_t length);
int64_t __absd_std_fs_set_len(uint64_t handle, uint64_t length);
int64_t __absd_std_fs_sync(uint64_t handle);
int64_t __absd_std_fs_fstat(uint64_t handle, struct absd_raw_attr *out);
int64_t __absd_std_fs_stat(const unsigned char *path, size_t length, struct absd_raw_attr *out);
int64_t __absd_std_fs_unlink(const unsigned char *path, size_t length);
int64_t __absd_std_fs_lock(uint64_t handle, uint32_t mode);   /* 0 unlock, 1 shared, 2 exclusive; never waits */
int64_t __absd_std_fs_set_readonly(uint64_t handle, uint32_t readonly);
int64_t __absd_std_fs_set_readonly_path(const unsigned char *path, size_t length, uint32_t readonly);
int64_t __absd_std_fs_mkdir(const unsigned char *path, size_t length);
int64_t __absd_std_fs_rmdir(const unsigned char *path, size_t length);
int64_t __absd_std_fs_rename(const unsigned char *from, size_t from_length,
                             const unsigned char *to, size_t to_length, uint32_t noreplace);
ptrdiff_t __absd_std_fs_readdir(const unsigned char *path, size_t length, uint64_t index,
                                unsigned char *name, size_t capacity, struct absd_raw_attr *out);
ptrdiff_t __absd_std_fs_canonical(const unsigned char *path, size_t length, unsigned char *out, size_t capacity);

/* Processes (runtime/src/process.rs, runtime/src/broker.rs). All strings
   have explicit lengths. env is the complete KEY=VALUE environment; empty
   cwd inherits the caller's logical cwd. Request data remains caller-owned. */
#define ABSD_STDIO_NULL          0u
#define ABSD_STDIO_PIPE          1u
#define ABSD_STDIO_INHERIT       2u
#define ABSD_STDIO_PARENT_STDOUT 3u
#define ABSD_STDIO_PARENT_STDERR 4u
#define ABSD_STDIO_HANDLE        5u
struct absd_raw_spawn {
    const unsigned char *path;
    size_t path_length;
    const size_t (*args)[2];
    size_t argc;
    const size_t (*env)[2];
    size_t envc;
    const unsigned char *cwd;
    size_t cwd_length;
    uint32_t stdio[3];
    uint64_t handles[3];
};
/* Account mode: 1 accounted, 0 legacy, negative error. Accounted consumers
   must require 1; closing or unexpected modes never select a legacy fallback.
   One process-local construction scope; finish stops publication but retains
   any real failed-start child. No scope operation kills or waits. */
int64_t __absd_std_process_account_mode(void);
int64_t __absd_std_process_construction_begin(void);
int64_t __absd_std_process_construction_finish(void);
/* failed_start: 1 with [actual child token, signed error bits], 0 with zeros,
   or negative error. This view does not transfer custody. Submit every owned
   child end intent before any reap. failed_start_end is intent-only;
   Both require the exact observed child token; stale tokens refuse -116.
   failed_start_reap is nonblocking and clears custody only on result 1,
   storing the actual four-word outcome. Pending/error retains the obligation. */
int64_t __absd_std_process_failed_start(uint64_t (*out)[2]);
int64_t __absd_std_process_failed_start_end(uint64_t token);
int64_t __absd_std_process_failed_start_reap(uint64_t token, uint64_t (*out)[4]);
uint64_t __absd_std_process_brokered(void);
int64_t __absd_std_process_spawn_image(const struct absd_raw_spawn *request, uint64_t (*out)[5]);
/* #234, EXPERIMENTAL and not a supported ABI: one resumable spawn per
   process (runtime/src/pending_spawn.rs), the binding of std's unstable
   CommandExt::spawn_pending. Visible only to a translation unit that
   defines ABSD_UNSTABLE_SPAWN_PENDING; no C caller exists. begin: a
   generation (> 0) or a refusal, -11 while another is unretired. poll: 0
   pending, 1 moved, 2 ready, else the refusal (retirement continues).
   retirement/cancel: -1 none, 0 retiring, 1 nothing started, 2 aborted,
   3 unreconciled, 4 failed-start custody, 5 fenced, release unconfirmed.
   Nothing here waits. */
#ifdef ABSD_UNSTABLE_SPAWN_PENDING
int64_t __absd_std_process_spawn_pending_begin(const struct absd_raw_spawn *request, uint64_t ticks);
int64_t __absd_std_process_spawn_pending_poll(uint64_t generation);
int64_t __absd_std_process_spawn_pending_complete(uint64_t generation, uint64_t (*out)[5]);
int64_t __absd_std_process_spawn_pending_cancel(uint64_t generation);
int64_t __absd_std_process_spawn_pending_retirement(uint64_t generation);
void __absd_std_process_spawn_pending_drop(uint64_t generation);
#endif
/* Crash records (#231): INHERIT for the next spawn only. The kernel gives
   that child capture iff this process's own spawn flag still holds when the
   child is published. 1 requested, 0 the kernel does not take it (spawn
   without it; not a refusal). The only C crash-record request; only
   cports/spawn/absd_spawn.c may call it (scripts/check-wait-outcome-pc-contract.py). */
int64_t __absd_std_process_crash_record_inherit_next_child(void);
int64_t __absd_std_process_kill(uint64_t token);
int64_t __absd_std_process_end_intent(uint64_t token);
int64_t __absd_std_process_spawn(const unsigned char *path, size_t path_length,
                                 const size_t (*args)[2], size_t argc, uint64_t (*out)[5]);
int64_t __absd_std_process_wait(uint64_t slot, uint64_t nonblocking, int64_t *value);
/* As __absd_std_process_wait, also storing the outcome record {kind (1 exited,
   2 faulted, 3 killed), status or vector, fault address, error code}: 1 when it
   is the kernel's own record, 2 when rebuilt from init's EXITED value (a
   brokered child: fault address and error code unknown, stored as zero). */
int64_t __absd_std_process_wait_outcome(uint64_t slot, uint64_t nonblocking, int64_t *value,
                                        uint64_t (*record)[4]);
/* As __absd_std_process_wait_outcome with the faulting PC as a fifth word (#231):
   1 for the kernel's record with the PC, 3 for the kernel's record without it
   (a kernel predating wait_outcome_pc; the word is zero), 2 for a brokered
   child (address, error and PC unknown, zero). */
int64_t __absd_std_process_wait_outcome_pc(uint64_t slot, uint64_t nonblocking, int64_t *value,
                                           uint64_t (*record)[5]);
/* handle_read with a nonzero timeout (ticks) returns this, the kernel's own
   number (runtime/src/broker.rs ERROR_TIMEOUT), when the timeout passes
   first. Compare against it, never against a libc's -ETIMEDOUT: Picolibc
   numbers ETIMEDOUT 116. */
#define ABSD_RUNTIME_TIMEOUT (-110)
ptrdiff_t __absd_std_handle_read(uint64_t handle, unsigned char *bytes, size_t length, uint64_t timeout);
ptrdiff_t __absd_std_handle_write(uint64_t handle, const unsigned char *bytes, size_t length);
int64_t __absd_std_handle_close(uint64_t handle);

/* Managed foreground keys, pairwise with the original terminal supervisor.
   Enter declares unused terminal data input. Read delivers one 1..32-byte
   payload, never into stdin. Restore waits for the matching acknowledgement.
   Enter and restore return 0 on success. Refusals are native negative codes. */
int64_t __absd_std_foreground_enter(void);
int64_t __absd_std_foreground_read(unsigned char *bytes, size_t capacity);
int64_t __absd_std_foreground_restore(void);

/* Private native terminal observation, not termios/ioctl. Returns 1 and
   writes columns/rows when observed, or 0 when dimensions are unknown. */
int __absd_terminal_size(uint32_t *cell_columns, uint32_t *cell_rows);
/* Attested terminal standard-stream mask and C foreground byte adapter. */
uint32_t __absd_c_terminal_roles(void);
int64_t __absd_c_terminal_mode(int flags);
int64_t __absd_c_wait_input(uint64_t timeout);
size_t __absd_c_take_terminal(unsigned char *bytes, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
