#include <errno.h>
#include <stddef.h>
#include "pd_process.h"
#ifndef PD_PROCESS_RESTRICTED_HOST
#include "../spawn/absd_spawn.h"
/* make's shell commands run through the shared spawn unit (cports/spawn),
   which holds custody of the one child and poisons on any failure after
   construction begins. This adapter only shapes the shell's argv. */
struct pd_process_result pd_process_execute(const struct pd_process_request *q)
{
    static const enum pd_process_state states[] = {
        [ABSD_SPAWN_NOT_STARTED] = PD_NOT_STARTED,
        [ABSD_SPAWN_EXITED] = PD_EXITED,
        [ABSD_SPAWN_FAULTED] = PD_FAULTED,
        [ABSD_SPAWN_KILLED] = PD_KILLED,
        [ABSD_SPAWN_RUNTIME_ERROR] = PD_RUNTIME_ERROR
    };
    int valid = q && q->shell && q->shell[0] == '/' && q->command &&
        (q->kind == PD_RECIPE || q->kind == PD_EVALUATION);
    const char *argv[5] = {0};
    size_t argc = 0;
    if (valid) {
        argv[argc++] = q->shell;
        if (q->kind == PD_RECIPE && !q->ignore_exit)
            argv[argc++] = "-e";
        argv[argc++] = "-c";
        argv[argc++] = q->command;
        argv[argc++] = "pdpmake";
    }
    /* An invalid request reaches the unit without a path, so the unit refuses
       it EINVAL after its own busy check: the order this adapter always had. */
    struct absd_spawn_request request = {
        .path = valid ? q->shell : NULL,
        .argv = argv,
        .argc = argc,
        .capture_stdout = valid && q->kind == PD_EVALUATION,
        /* Recipes and evaluations get crash capture iff make itself has it,
           as the kernel decides when the child is published (#231). */
        .crash_record = absd_spawn_crash_follow
    };
    struct absd_spawn_result u = absd_spawn_run(&request);
    int failed = u.error_number || u.cleanup_error || u.unaccounted;
    return (struct pd_process_result){
        .state = states[u.state],
        .error_number = u.error_number,
        .detail = u.detail,
        .output = u.output,
        .output_length = u.output_length,
        .child = u.child,
        .cleanup_error = u.cleanup_error,
        .cleanup_pending = u.cleanup_pending,
        .native_error = u.native_error,
        .cleanup_native = u.cleanup_native,
        .reason = failed ? absd_spawn_reason(&u) : NULL,
        .unaccounted = u.unaccounted
    };
}
#else
struct pd_process_result pd_process_execute(const struct pd_process_request *q)
{
    (void)q;
    return (struct pd_process_result){.state = PD_NOT_STARTED, .error_number = ENOSYS};
}
#endif

struct pd_process_result
pd_process_request(enum pd_process_kind kind, const char *command)
{
    struct pd_process_request request = {kind, "/bin/absd-sh", command, 0};
    return pd_process_execute(&request);
}
