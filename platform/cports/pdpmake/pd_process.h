#ifndef PD_PROCESS_H
#define PD_PROCESS_H
enum pd_process_kind {
    PD_RECIPE,
    PD_EVALUATION
};
#include <stddef.h>
#include <stdint.h>
enum pd_process_state {
    PD_NOT_STARTED,
    PD_EXITED,
    PD_FAULTED,
    PD_KILLED,
    PD_RUNTIME_ERROR
};
struct pd_process_request {
    enum pd_process_kind kind;
    const char *shell;
    const char *command;
    int ignore_exit;
};
/* output is caller-owned, raw captured bytes followed by NUL. Only PD_EXITED
   is an ordinary recipe status. cleanup_pending forbids further requests;
   the caller must exit nonzero through the accounted kernel teardown path. */
struct pd_process_result {
    enum pd_process_state state;
    int error_number;
    uint64_t detail;
    char *output;
    size_t output_length;
    uint64_t child;
    int cleanup_error;
    int cleanup_pending;
    /* The runtime's raw codes behind error_number and cleanup_error, 0 when
       the unit refused by itself (absd_spawn.h). */
    int64_t native_error;
    int64_t cleanup_native;
    /* Why the request failed, for the user (absd_spawn_reason); NULL when
       there is no error, only a status. */
    const char *reason;
    /* 1 when no child can run on this kernel: process accounting is off. */
    int unaccounted;
};
struct pd_process_result pd_process_execute(const struct pd_process_request *request);
struct pd_process_result pd_process_request(enum pd_process_kind kind, const char *command);
#endif
