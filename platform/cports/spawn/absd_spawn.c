#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "absd_spawn.h"
extern char **environ;
#if defined(ABSD_SPAWN_HOST_REFERENCE)
/* The Linux REFERENCE builds of xargs and env only (userland/Makefile), so
   their host cases run real children: posix_spawn and waitpid, with the same
   request rules (argv[0] is the path; absd_spawn_check), refusals and stop
   rule as the ABSD body, and no custody state. Exited and signalled children
   map to EXITED and KILLED (detail: the status or the signal). A failed
   posix_spawn is the ABSD spawn refusal: RUNTIME_ERROR, and every later call
   EBUSY. Output capture is refused. */
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
static int poisoned;
const enum absd_spawn_crash absd_spawn_crash_follow = ABSD_SPAWN_CRASH_OFF;

struct absd_spawn_result absd_spawn_run(const struct absd_spawn_request *q)
{
    struct absd_spawn_result r = {.state = ABSD_SPAWN_NOT_STARTED};
    if (poisoned) {
        r.error_number = EBUSY;
        r.cleanup_pending = 1;
        return r;
    }
    int valid = q && q->path && strchr(q->path, '/') && q->argv && q->argc &&
                (q->crash_record == ABSD_SPAWN_CRASH_OFF || q->crash_record == ABSD_SPAWN_CRASH_ON ||
                 q->crash_record == ABSD_SPAWN_CRASH_INHERIT);
    for (size_t i = 0; valid && i < q->argc; ++i)
        valid = q->argv[i] != NULL;
    if (!valid || strcmp(q->argv[0], q->path)) {
        r.error_number = EINVAL;
        return r;
    }
    /* Linux has no crash records: ON and INHERIT are refused, as on a kernel
       without them (#231 decision B, item 6), never ignored. */
    if (q->crash_record != ABSD_SPAWN_CRASH_OFF || q->capture_stdout) {
        r.error_number = ENOTSUP;
        r.crash_unsupported = q->crash_record == ABSD_SPAWN_CRASH_INHERIT;
        return r;
    }
    if ((r.error_number = absd_spawn_check(q->path, q->argv, q->argc)))
        return r;
    char **argv = calloc(q->argc + 1, sizeof(*argv));
    if (!argv) {
        r.error_number = ENOMEM;
        return r;
    }
    memcpy(argv, q->argv, q->argc * sizeof(*argv));
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_t *action_ptr = NULL;
    if (q->null_stdin) {
        int action_error = posix_spawn_file_actions_init(&actions);
        if (action_error) {
            free(argv);
            r.error_number = action_error;
            return r;
        }
        action_error = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
        if (action_error) {
            posix_spawn_file_actions_destroy(&actions);
            free(argv);
            r.error_number = action_error;
            return r;
        }
        action_ptr = &actions;
    }
    pid_t pid;
    int error = posix_spawn(&pid, q->path, action_ptr, NULL, argv, environ);
    if (action_ptr)
        posix_spawn_file_actions_destroy(action_ptr);
    free(argv);
    if (error) {
        poisoned = 1;
        r.state = ABSD_SPAWN_RUNTIME_ERROR;
        r.error_number = error;
        return r;
    }
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            poisoned = 1;
            r.state = ABSD_SPAWN_RUNTIME_ERROR;
            r.error_number = errno;
            r.cleanup_pending = 1;
            r.child = (uint64_t)pid;
            return r;
        }
    }
    if (WIFEXITED(status)) {
        r.state = ABSD_SPAWN_EXITED;
        r.detail = (uint64_t)WEXITSTATUS(status);
    } else {
        r.state = ABSD_SPAWN_KILLED;
        r.detail = (uint64_t)WTERMSIG(status);
    }
    return r;
}
#elif !defined(ABSD_SPAWN_HOST_STUB)
#include "absd/kit.h"
#include "absd/runtime.h"
#define CAPTURE_LIMIT (64u * 1024u)
const enum absd_spawn_crash absd_spawn_crash_follow = ABSD_SPAWN_CRASH_INHERIT;
/* A serial adapter retains custody even when an observation refuses. Fatal
   make exit then invokes the existing bound-subtree kernel continuation. */
static struct {
    uint64_t token;
    uint64_t output;
    int failed_start;
    int poisoned;
} owned;

int absd_spawn_errno(int64_t native)
{
    switch (native) {
    case ABSD_SPAWN_RT_INVALID:
    case ABSD_SPAWN_RT_BAD_ENVIRONMENT:
        return EINVAL;
    case ABSD_SPAWN_RT_TOO_LARGE:
        return E2BIG;
    case ABSD_SPAWN_RT_NO_PATH_SEARCH:
        return ENOENT;
    case ABSD_SPAWN_RT_NOT_A_FILE:
        return EACCES;
    case ABSD_SPAWN_RT_IMAGE_TOO_LARGE:
        return ENOEXEC;
    case ABSD_SPAWN_RT_NOT_A_DIRECTORY:
        return ENOTDIR;
    case ABSD_SPAWN_RT_NOT_PERMITTED:
        return EPERM;
    case ABSD_SPAWN_RT_SESSION_PROCESS_LIMIT:
    case ABSD_SPAWN_RT_SESSION_LEASE_LIMIT:
    case ABSD_SPAWN_RT_SESSION_PIPE_LIMIT:
    case ABSD_SPAWN_RT_SESSION_START_BUSY:
        return EAGAIN;
    case -8:
        /* The kernel's staged spawn: not an image. The kit's file-error map
           has no -8 (no file call returns it), so it is named here. */
        return ENOEXEC;
    default:
        return native < 0 && native > -2000 ? absd_errno_from_native((long)native) : EIO;
    }
}

/* Every hook result the unit reports passes through one of these two, and
   so through absd_spawn_errno: an error and its raw source travel together. */
static void runtime_error(struct absd_spawn_result *r, int64_t native)
{
    r->error_number = absd_spawn_errno(native);
    r->native_error = native;
}

static void runtime_cleanup(struct absd_spawn_result *r, int64_t native)
{
    r->cleanup_error = absd_spawn_errno(native);
    r->cleanup_native = native;
}

/* The first error wins: own is the unit's own errno, used when native (a
   hook's raw result) is 0. */
static struct absd_spawn_result fail(struct absd_spawn_result r, int own, int64_t native)
{
    r.state = ABSD_SPAWN_RUNTIME_ERROR;
    if (!r.error_number) {
        if (native)
            runtime_error(&r, native);
        else
            r.error_number = own;
    }
    if (owned.token) {
        int64_t status = owned.failed_start
            ? __absd_std_process_failed_start_end(owned.token)
            : __absd_std_process_end_intent(owned.token);
        if (status < 0)
            runtime_cleanup(&r, status);
        else {
            /* Fixed bound, never extended by repeated intent or pending polls. */
            uint64_t start = __absd_std_ticks();
            for (;;) {
                uint64_t record[4] = {0};
                int64_t value = 0;
                status = owned.failed_start
                    ? __absd_std_process_failed_start_reap(owned.token, &record)
                    : __absd_std_process_wait_outcome(owned.token, 1, &value, &record);
                if (status == 1) {
                    owned.token = 0;
                    break;
                }
                if (status < 0 || status > 1) {
                    runtime_cleanup(&r, status);
                    break;
                }
                uint64_t now = __absd_std_ticks();
                if (now < start || now - start >= 1000) {
                    r.cleanup_error = ETIMEDOUT;
                    break;
                }
            }
        }
    }
    if (owned.output) {
        int64_t status = __absd_std_handle_close(owned.output);
        if (status < 0) {
            if (!r.cleanup_error)
                runtime_cleanup(&r, status);
        } else
            owned.output = 0;
    }
    r.child = owned.token;
    r.cleanup_pending = owned.token != 0 || owned.output != 0;
    /* Any infrastructure failure ends this make, even after successful reap. */
    owned.poisoned = 1;
    free(r.output);
    r.output = NULL;
    r.output_length = 0;
    return r;
}

/* argv[0] here; a hole after it is absd_spawn_check's EINVAL, still before
   any runtime call. */
static int valid_argv(const char *const *argv, size_t argc)
{
    return argv && argc && argv[0];
}

struct absd_spawn_result absd_spawn_run(const struct absd_spawn_request *q)
{
    struct absd_spawn_result r = {.state = ABSD_SPAWN_NOT_STARTED};
    if (owned.poisoned || owned.token || owned.output) {
        r.error_number = EBUSY;
        r.cleanup_pending = 1;
        r.child = owned.token;
        return r;
    }
    if (!q || !q->path || !strchr(q->path, '/') || !valid_argv(q->argv, q->argc) ||
        strcmp(q->argv[0], q->path) ||
        (q->crash_record != ABSD_SPAWN_CRASH_OFF && q->crash_record != ABSD_SPAWN_CRASH_ON &&
         q->crash_record != ABSD_SPAWN_CRASH_INHERIT)) {
        r.error_number = EINVAL;
        return r;
    }
    /* The kit has no C request for ON (#231; only absd-sh asks for capture
       outright), so ON is refused before construction, never dropped. */
    if (q->crash_record == ABSD_SPAWN_CRASH_ON) {
        r.error_number = ENOTSUP;
        return r;
    }
    /* A request past the runtime's bounds would fail after construction
       begins, and poison: refuse it here instead. */
    if ((r.error_number = absd_spawn_check(q->path, q->argv, q->argc)))
        return r;
    int64_t status = __absd_std_process_account_mode();
    if (status < 0) {
        runtime_error(&r, status);
        return r;
    }
    if (status != 1) {
        r.error_number = ENOTSUP;
        r.native_error = status;
        r.unaccounted = 1;
        return r;
    }
    size_t envc = 0;
    while (environ && environ[envc])
        ++envc;
    size_t (*env)[2] = calloc(envc ? envc : 1, sizeof(*env));
    if (!env) {
        r.error_number = ENOMEM;
        return r;
    }
    for (size_t i = 0; i < envc; ++i) {
        env[i][0] = (size_t)environ[i];
        env[i][1] = strlen(environ[i]);
    }
    /* argv[0] is the path, which the runtime delivers as the program name;
       the startup record's arguments are argv[1..]. */
    const char *const *arg = q->argv + 1;
    size_t argc = q->argc - 1;
    size_t (*args)[2] = calloc(argc ? argc : 1, sizeof(*args));
    if (!args) {
        free(env);
        r.error_number = ENOMEM;
        return r;
    }
    for (size_t i = 0; i < argc; ++i) {
        args[i][0] = (size_t)arg[i];
        args[i][1] = strlen(arg[i]);
    }
    struct absd_raw_spawn spawn = {
        .path = (const unsigned char *)q->path,
        .path_length = strlen(q->path),
        .args = (const size_t (*)[2])args,
        .argc = argc,
        .env = (const size_t (*)[2])env,
        .envc = envc,
        .cwd = (const unsigned char *)"",
        .cwd_length = 0,
        .stdio = {
            q->null_stdin ? ABSD_STDIO_NULL : ABSD_STDIO_INHERIT,
            q->capture_stdout ? ABSD_STDIO_PIPE : ABSD_STDIO_INHERIT,
            ABSD_STDIO_INHERIT
        }
    };
    status = __absd_std_process_construction_begin();
    if (status < 0) {
        free(env);
        free(args);
        runtime_error(&r, status);
        return r;
    }
    /* INHERIT is a one-shot the next spawn_image spends, so it is armed only
       here, inside the scope and immediately before that call: a refused
       construction_begin above leaves nothing armed for a later spawn. The
       kernel decides under its lock whether the child gets capture (iff this
       process's own flag holds). The hook answers 1 (armed) or 0 (a kernel
       without INHERIT: nothing armed), and nothing else (runtime.h; process.rs
       returns crash_record_inherit_next_child's bool). 0 is refused, ENOTSUP,
       never ignored (#231 decision B, item 6): nothing was armed or spawned,
       so the scope is closed and the unit is not poisoned. Any other answer is
       outside that contract: a runtime error, translated, and the unit stops. */
    if (q->crash_record == ABSD_SPAWN_CRASH_INHERIT) {
        int64_t inherit = __absd_std_process_crash_record_inherit_next_child();
        if (inherit != 1) {
            int64_t closed = __absd_std_process_construction_finish();
            free(env);
            free(args);
            if (inherit != 0) {
                runtime_error(&r, inherit);
                if (closed < 0)
                    runtime_cleanup(&r, closed);
                return fail(r, 0, 0);
            }
            r.error_number = ENOTSUP;
            r.crash_unsupported = 1;
            if (closed < 0) {
                runtime_cleanup(&r, closed);
                return fail(r, 0, 0);
            }
            return r;
        }
    }
    uint64_t ends[5] = {0};
    int64_t started = __absd_std_process_spawn_image(&spawn, &ends);
    int64_t finished = __absd_std_process_construction_finish();
    free(env);
    free(args);
    if (started < 0) {
        runtime_error(&r, started);
        uint64_t failed[2] = {0};
        status = __absd_std_process_failed_start(&failed);
        if (status == 1) {
            owned.token = failed[0];
            owned.failed_start = 1;
        }
        if (status < 0 || status > 1)
            runtime_cleanup(&r, status);
        if (finished < 0 && !r.cleanup_error)
            runtime_cleanup(&r, finished);
        return fail(r, 0, 0);
    }
    owned.token = ends[0];
    owned.output = ends[3];
    owned.failed_start = 0;
    if (finished < 0)
        return fail(r, 0, finished);
    if (!(owned.token & (1ull << 63)) || ends[2] || ends[4] ||
        (q->capture_stdout ? !owned.output : owned.output != 0))
        return fail(r, EIO, 0);
    int eof = !q->capture_stdout, reaped = 0;
    if (!eof) {
        r.output = malloc(CAPTURE_LIMIT + 1);
        if (!r.output)
            return fail(r, ENOMEM, 0);
    }
    uint64_t after_reap = 0;
    while (!eof || !reaped) {
        if (!eof) {
            unsigned char buf[256];
            ptrdiff_t count = __absd_std_handle_read(owned.output, buf, sizeof(buf), 1);
            if (count == 0)
                eof = 1;
            else if (count > 0) {
                if (count > (ptrdiff_t)sizeof(buf) ||
                    (size_t)count > CAPTURE_LIMIT - r.output_length)
                    return fail(r, EOVERFLOW, 0);
                if (memchr(buf, 0, (size_t)count))
                    return fail(r, EILSEQ, 0);
                memcpy(r.output + r.output_length, buf, (size_t)count);
                r.output_length += (size_t)count;
            } else if (count != ABSD_RUNTIME_TIMEOUT)
                /* No output within the read's timeout is the kernel's own
                   number, not this libc's ETIMEDOUT; anything else ends it. */
                return fail(r, 0, count);
        }
        if (!reaped) {
            uint64_t record[4] = {0};
            int64_t value = 0;
            status = __absd_std_process_wait_outcome(owned.token, 1, &value, &record);
            if (status == 1) {
                owned.token = 0;
                reaped = 1;
                after_reap = __absd_std_ticks();
                r.detail = record[1];
                switch (record[0]) {
                case 1:
                    r.state = ABSD_SPAWN_EXITED;
                    break;
                case 2:
                    r.state = ABSD_SPAWN_FAULTED;
                    break;
                case 3:
                    r.state = ABSD_SPAWN_KILLED;
                    break;
                default:
                    return fail(r, EIO, 0);
                }
            } else if (status < 0 || status > 1)
                return fail(r, 0, status);
        }
        if (reaped && !eof) {
            uint64_t now = __absd_std_ticks();
            if (now < after_reap || now - after_reap >= 1000)
                return fail(r, ETIMEDOUT, 0);
        }
    }
    if (owned.output) {
        status = __absd_std_handle_close(owned.output);
        if (status < 0)
            return fail(r, 0, status);
        owned.output = 0;
    }
    if (r.output)
        r.output[r.output_length] = 0;
    return r;
}
#else
const enum absd_spawn_crash absd_spawn_crash_follow = ABSD_SPAWN_CRASH_OFF;
struct absd_spawn_result absd_spawn_run(const struct absd_spawn_request *q)
{
    (void)q;
    return (struct absd_spawn_result){.state = ABSD_SPAWN_NOT_STARTED, .error_number = ENOSYS};
}
#endif

/* encode_startup (broker/src/lib.rs): an 8-byte magic, a 2-byte role count
   and 2 bytes per role, then the arguments and environ, each a 2-byte count
   and every string as a 2-byte length and its bytes, then cwd and the
   program name (the path) as strings. argv[0] is that name, never an
   argument. parse_startup then requires every environment key non-empty and
   unique. */
int absd_spawn_check(const char *path, const char *const *argv, size_t argc)
{
    if (!path || !argv || !argc)
        return EINVAL;
    size_t name = strlen(path);
    if (name > ABSD_SPAWN_MAX_NAME)
        return ENAMETOOLONG;
    if (argc - 1 > ABSD_SPAWN_MAX_ARGC)
        return E2BIG;
    size_t bytes = 8 + 2 + 2 * ABSD_SPAWN_ROLE_RESERVE + 2 + 2 + (2 + ABSD_SPAWN_MAX_CWD) + 2 + name;
    for (size_t i = 0; i < argc; ++i) {
        if (!argv[i])
            return EINVAL;
        if (i)
            bytes += 2 + strlen(argv[i]);
        if (bytes > ABSD_SPAWN_MAX_RECORD)
            return E2BIG;
    }
    size_t envc = 0;
    for (; environ && environ[envc]; ++envc) {
        const char *entry = environ[envc];
        size_t len = strlen(entry);
        if (envc == ABSD_SPAWN_MAX_ENVC || len > ABSD_SPAWN_MAX_ENV_ENTRY)
            return E2BIG;
        bytes += 2 + len;
        if (bytes > ABSD_SPAWN_MAX_RECORD)
            return E2BIG;
        const char *eq = strchr(entry, '=');
        if (!eq || eq == entry)
            return EINVAL;
        size_t key = (size_t)(eq - entry) + 1;
        for (size_t j = 0; j < envc; ++j)
            if (!strncmp(environ[j], entry, key))
                return EINVAL;
    }
    return 0;
}

int absd_spawn_fits(const char *path, const char *const *argv, size_t argc)
{
    return absd_spawn_check(path, argv, argc) == 0;
}

const char *absd_spawn_reason(const struct absd_spawn_result *r)
{
    if (r->unaccounted)
        return "process accounting is not enabled (accounted FSD profile required); "
               "run the command directly from the session shell";
    if (r->crash_unsupported)
        return "crash-record inheritance not supported by this kernel";
    switch (r->native_error) {
    case ABSD_SPAWN_RT_INVALID:
        return "invalid spawn request";
    case ABSD_SPAWN_RT_TOO_LARGE:
        return "argument list or environment too large to spawn";
    case ABSD_SPAWN_RT_NO_PATH_SEARCH:
        return "no search path";
    case ABSD_SPAWN_RT_BAD_ENVIRONMENT:
        return "malformed environment entry";
    case ABSD_SPAWN_RT_NOT_A_FILE:
        return "not a regular file";
    case ABSD_SPAWN_RT_IMAGE_TOO_LARGE:
        return "image too large";
    case ABSD_SPAWN_RT_NOT_A_DIRECTORY:
        return "working directory is not a directory";
    case ABSD_SPAWN_RT_NOT_PERMITTED:
        /* Keep the Rust std -2015 wording; test-spawn-consumers.py compares it. */
        return "this process has no spawn right: it was started without one (see process(7))";
    case ABSD_SPAWN_RT_SESSION_PROCESS_LIMIT:
        return "this session is at its limit of 8 processes, counting its shell (see process(7))";
    case ABSD_SPAWN_RT_SESSION_LEASE_LIMIT:
        return "this session is at its limit of 8 file-server leases (see process(7))";
    case ABSD_SPAWN_RT_SESSION_PIPE_LIMIT:
        return "this session is at its limit of 24 pipes for program input and output (see process(7))";
    case ABSD_SPAWN_RT_SESSION_START_BUSY:
        return "another program in this session is starting; a session starts one at a time (see process(7))";
    default:
        return strerror(r->error_number ? r->error_number : r->cleanup_error);
    }
}
