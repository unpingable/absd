#define _POSIX_C_SOURCE 200809L
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "../pd_process.h"

struct pd_process_result pd_process_execute(const struct pd_process_request *q)
{
    struct pd_process_result r = {.state = PD_EXITED};
    fprintf(stderr, "MOCK shell=%s ignore=%d command=%s\n",
            q->shell, q->ignore_exit, q->command);
    if (!strcmp(q->command, "exit7"))
        r.detail = 7;
    if (!strcmp(q->command, "fault")) {
        r.state = PD_FAULTED;
        r.detail = 14;
    }
    if (!strcmp(q->command, "killed"))
        r.state = PD_KILLED;
    if (!strcmp(q->command, "refused")) {
        r.state = PD_NOT_STARTED;
        r.error_number = 38;
    }
    if (!strcmp(q->command, "pending")) {
        r.state = PD_RUNTIME_ERROR;
        r.error_number = 5;
        r.cleanup_pending = 1;
        r.child = 19;
        r.cleanup_error = 110;
    }
    if (q->kind == PD_EVALUATION) {
        r.output = strdup("  alpha\nbeta\n\n");
        r.output_length = strlen(r.output);
    }
    return r;
}

struct pd_process_result pd_process_request(enum pd_process_kind kind, const char *command)
{
    struct pd_process_request q = {kind, "/bin/absd-sh", command, 0};
    return pd_process_execute(&q);
}
