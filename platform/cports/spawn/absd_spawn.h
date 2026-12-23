#ifndef ABSD_SPAWN_H
#define ABSD_SPAWN_H
/* One accounted child at a time, from an argv the caller shapes
   (SPAWN-UNIT-DESIGN rev 3). Compiled into each consumer; not part of the C
   kit. The child's environment is the caller's environ, verbatim, within the
   runtime's bounds (absd_spawn_fits); its cwd and stderr are inherited,
   and stdin is inherited unless null_stdin requests the null device. */
#include <stddef.h>
#include <stdint.h>
enum absd_spawn_state {
    ABSD_SPAWN_NOT_STARTED,
    ABSD_SPAWN_EXITED,
    ABSD_SPAWN_FAULTED,
    ABSD_SPAWN_KILLED,
    ABSD_SPAWN_RUNTIME_ERROR
};
/* Crash-record request for this spawn (#231). OFF, the zero value, requests
   nothing and makes no crash-record call. INHERIT asks the kernel to give
   the child capture iff this process's own capture flag still holds when the
   child is published (the runtime's one INHERIT hook, runtime.h, armed for
   this spawn alone, after construction begins); nothing here reads
   that flag, and no environment variable carries it. On a kernel without
   INHERIT the request is refused, never ignored (#231 decision B, item 6):
   ENOTSUP, NOT_STARTED, crash_unsupported set, nothing spawned, the scope
   closed and the unit not poisoned. ON is refused before construction,
   ENOTSUP and NOT_STARTED: the kit has no C request for capture outright
   (only absd-sh asks). The host variants have no crash records and refuse
   both. */
enum absd_spawn_crash {
    ABSD_SPAWN_CRASH_OFF = 0,
    ABSD_SPAWN_CRASH_ON,
    ABSD_SPAWN_CRASH_INHERIT
};
/* The request for a consumer that passes its own capture on to its children
   (make, xargs, env): INHERIT in the ABSD build; OFF in the host variants,
   which have no crash records and would refuse INHERIT. */
extern const enum absd_spawn_crash absd_spawn_crash_follow;
struct absd_spawn_request {
    /* Must contain '/'; a relative path resolves against the inherited cwd.
       A bare name is EINVAL before any runtime call. */
    const char *path;
    /* argv[0..argc-1], argc >= 1 and no element NULL. The runtime names the
       child itself: the child's argv[0] is always the path, and only
       argv[1..argc-1] travel in its startup record, verbatim. So argv[0] must
       equal path, byte for byte; any other argv[0] could not be delivered and
       is EINVAL before any runtime call. A caller that shows the user another
       name keeps it for its own messages. */
    const char *const *argv;
    size_t argc;
    /* 0: stdout inherited. 1: stdout piped and captured, at most 64 KiB and no
       NUL byte, returned NUL-terminated in output. */
    int capture_stdout;
    enum absd_spawn_crash crash_record;
    /* 1: the child reads stdin from the null device, not the caller's input.
       Zero-initialized requests keep the inherited stdin used by make/env. */
    int null_stdin;
};
/* output is caller-owned. Only EXITED is an ordinary status. A nonzero
   error_number, cleanup_error or cleanup_pending, or RUNTIME_ERROR, reports a
   failure. On a supervision failure (cleanup_error, cleanup_pending or
   RUNTIME_ERROR), the caller stops spawning and exits nonzero through the
   accounted teardown path. An interactive caller may finish unrelated work,
   such as saving an editor buffer. Clean preflight refusals leave the unit
   usable. Once the unit is poisoned, every later call returns EBUSY.

   error_number and cleanup_error are always this libc's errno values. Where
   one comes from a runtime hook, native_error or cleanup_native holds the
   hook's raw result (a negative runtime code: Linux-numbered, or the
   runtime's own -2000 and below; or a positive result the hook never
   gives, EIO) and the errno is its translation by absd_spawn_errno, the one
   place the unit converts; where the unit refuses by itself the native
   field is 0. */
struct absd_spawn_result {
    enum absd_spawn_state state;
    int error_number;
    uint64_t detail;
    char *output;
    size_t output_length;
    uint64_t child;
    int cleanup_error;
    int cleanup_pending;
    int64_t native_error;
    int64_t cleanup_native;
    /* 1 when the refusal is the kernel's account mode (not accounted, so no
       child can be started here): error_number ENOTSUP, NOT_STARTED, and
       native_error the mode the runtime reported when it was not an error. */
    int unaccounted;
    /* 1 when the refusal is crash_record INHERIT on a kernel (or host) without
       it: error_number ENOTSUP, NOT_STARTED, native_error 0. */
    int crash_unsupported;
};
struct absd_spawn_result absd_spawn_run(const struct absd_spawn_request *request);

/* The runtime's per-spawn bounds (broker/src/lib.rs MAX_ARGC, MAX_ENVC,
   MAX_ENV_ENTRY, MAX_CWD, MAX_STARTUP). The argc bound counts the startup
   record's arguments, argv[1..]: argv[0] travels as the program name. */
#define ABSD_SPAWN_MAX_ARGC 32
#define ABSD_SPAWN_MAX_ENVC 32
#define ABSD_SPAWN_MAX_ENV_ENTRY 1024
#define ABSD_SPAWN_MAX_CWD 1024
#define ABSD_SPAWN_MAX_RECORD 8192
/* The program name (the path) is bounded on its own: parse_startup refuses a
   name over MAX_CWD bytes (broker/src/lib.rs, "Optional program name"). */
#define ABSD_SPAWN_MAX_NAME ABSD_SPAWN_MAX_CWD
/* Startup roles are the runtime's to choose; this many are reserved. */
#define ABSD_SPAWN_ROLE_RESERVE 64

/* 0 if spawning path with argv[0..argc-1] and the current environ is a
   request the runtime's startup encoding takes, else the errno absd_spawn_run
   refuses it with, before any runtime call and without poisoning. Field by
   field, against what encode_startup and parse_startup (broker/src/lib.rs)
   and spawn (runtime/src/process.rs) refuse:
   - the name (the path): ENAMETOOLONG over ABSD_SPAWN_MAX_NAME bytes
     (parse_startup's program-name bound; the runtime's -2002); empty, NUL
     and no '/' cannot pass the caller's rules (a C string, '/' required);
   - the arguments argv[1..]: E2BIG past ABSD_SPAWN_MAX_ARGC
     (encode_startup's count, -2003); no NUL inside (a C string);
   - the environment: E2BIG past ABSD_SPAWN_MAX_ENVC entries or an entry
     over ABSD_SPAWN_MAX_ENV_ENTRY bytes; EINVAL for an entry with no '=' or
     an empty key (spawn's -2011) or a key given twice (parse_startup, -2002);
   - the record: E2BIG past ABSD_SPAWN_MAX_RECORD, counted as encode_startup
     writes it (magic, role count, ABSD_SPAWN_ROLE_RESERVE roles, both
     counts, each argument and entry with its 2-byte length, the cwd at its
     longest, ABSD_SPAWN_MAX_CWD, and the name);
   - the cwd is not the caller's: the runtime's own current directory is
     reserved at full length. It is always "/" or what valid_cwd
     (broker/src/lib.rs) accepts, a non-empty absolute path of at most
     MAX_CWD bytes with no NUL and no empty, "." or ".." component: its slot
     is private to runtime/src/cwd.rs, read only by get() (default "/") and
     written only by set(), which stores nothing valid_cwd refuses.
     scripts/test-spawn-runtime.py checks that structure and valid_cwd's
     behaviour, each rule with a mutant.
   It errs only toward refusing: what it accepts, the runtime's encoding
   accepts. Refusals of the image itself (missing, not a regular file, not an
   image) remain the runtime's, after construction begins. Pure: no runtime
   call, no allocation. */
int absd_spawn_check(const char *path, const char *const *argv, size_t argc);
/* absd_spawn_check(...) == 0, for callers that size their own batches. */
int absd_spawn_fits(const char *path, const char *const *argv, size_t argc);

/* The runtime's own refusal codes (runtime/src/process.rs SPAWN_*). */
#define ABSD_SPAWN_RT_INVALID (-2002)
#define ABSD_SPAWN_RT_TOO_LARGE (-2003)
#define ABSD_SPAWN_RT_NO_PATH_SEARCH (-2010)
#define ABSD_SPAWN_RT_BAD_ENVIRONMENT (-2011)
#define ABSD_SPAWN_RT_NOT_A_FILE (-2012)
#define ABSD_SPAWN_RT_IMAGE_TOO_LARGE (-2013)
#define ABSD_SPAWN_RT_NOT_A_DIRECTORY (-2014)
#define ABSD_SPAWN_RT_NOT_PERMITTED (-2015)
/* An accounted start refused at a fixed session ceiling, named by the
   runtime only when the kernel's own-account occupancy confirms it. */
#define ABSD_SPAWN_RT_SESSION_PROCESS_LIMIT (-2016)
#define ABSD_SPAWN_RT_SESSION_LEASE_LIMIT (-2017)
#define ABSD_SPAWN_RT_SESSION_PIPE_LIMIT (-2018)
#define ABSD_SPAWN_RT_SESSION_START_BUSY (-2019)

/* The one translation from a runtime hook's negative result to this libc's
   errno. The runtime's own codes map to the POSIX errno a caller acts on
   (invalid and malformed environment EINVAL, too large E2BIG, no path search
   ENOENT, not a regular file EACCES, image too large ENOEXEC, cwd not a
   directory ENOTDIR); the kernel's staged-spawn -8 is ENOEXEC; other
   Linux-numbered codes map by name through the kit (absd_errno_from_native);
   anything else is EIO. Defined only in the ABSD
   build; the host variants never see a runtime code. */
int absd_spawn_errno(int64_t native);

/* Text for a result's error: why an unaccounted refusal happened, that
   INHERIT is unsupported ("crash-record inheritance not supported by this
   kernel"), the runtime's own refusal by name (from native_error), or
   strerror of error_number. Never NULL. */
const char *absd_spawn_reason(const struct absd_spawn_result *result);

/* absd_spawn_path.c: the PATH search for argv-exec callers (xargs, env),
   outside the custody body above, which never calls it.

   The command a name runs. A name containing '/' is copied as given.
   Otherwise each element of PATH is tried in order (unset: "/bin"; an empty
   element: "."; a relative element stays relative), and the first
   ELEMENT/name that stat reports as a regular file is copied; there is no
   execute bit on ABSD, so a regular file that is not an image is refused at
   spawn instead. Returns 0, ENOENT (an empty name, or no match), or
   ENAMETOOLONG (no match, and some candidate did not fit out_size). */
int absd_spawn_search(const char *name, char *out, size_t out_size);

/* Resolve argv commands before opening a construction scope. A supported
   shebang uses /bin/sh with the script path as a separate first operand.
   Only a regular file is probed. Other files and unreadable paths still
   receive the runtime's native start disposition. */
struct absd_spawn_program {
    char path[4096];
    int script;
};
int absd_spawn_resolve(const char *name, struct absd_spawn_program *program);
const char *absd_spawn_resolve_reason(int error);
/* Use the original path and vector in q. Both functions count the script
   operand against the same bounds that absd_spawn_run enforces. */
int absd_spawn_program_check(const struct absd_spawn_program *program,
                            const char *const *argv, size_t argc);
struct absd_spawn_result absd_spawn_program_run(const struct absd_spawn_program *program,
                                                struct absd_spawn_request q);
#endif
