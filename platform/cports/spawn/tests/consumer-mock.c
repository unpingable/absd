/* Mock runtime hooks for the spawn unit's consumers (scripts/
   test-spawn-consumers.py): the patched xargs and env, linked with the real
   ABSD unit, against a scripted runtime. MOCK lists one outcome per spawn,
   comma-separated, read once at start-up (env may clear environ before it
   spawns):
     exit:N     the child exits N        fault:N   faulted, vector N
     kill:N     killed, detail N         refuse:N  spawn_image returns -N
                                         (a runtime number, never a host macro)
     finish:N   construction_finish returns -N after a started child
     wait:N     wait_outcome returns -N during supervision and cleanup
   and, first, optionally account:N (account mode N), then inherit:N (the
   crash-record INHERIT hook's answer; default 1). Spawns past the list
   exit 0. Every ABI call is logged to MOCK_LOG, one line each; a spawn line
   carries the path, argc, every argument and every environment entry. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "absd/runtime.h"

static const uint64_t token = (1ull << 63) | 9;
static char script[256];
static const char *next;
static long account = 1, inherit = 1;
static FILE *log_file;
static char kind[16];
static long value;

__attribute__((constructor)) static void start(void)
{
    const char *m = getenv("MOCK"), *l = getenv("MOCK_LOG");
    snprintf(script, sizeof(script), "%s", m ? m : "");
    next = script;
    if (!strncmp(next, "account:", 8)) {
        account = strtol(next + 8, NULL, 10);
        next = strchr(next, ',') ? strchr(next, ',') + 1 : "";
    }
    if (!strncmp(next, "inherit:", 8)) {
        inherit = strtol(next + 8, NULL, 10);
        next = strchr(next, ',') ? strchr(next, ',') + 1 : "";
    }
    log_file = fopen(l ? l : "/dev/null", "w");
    if (!log_file)
        abort();
    setvbuf(log_file, NULL, _IONBF, 0);
}

static void take(void)
{
    strcpy(kind, "exit");
    value = 0;
    if (!*next)
        return;
    const char *colon = strchr(next, ':');
    size_t n = (size_t)(colon - next);
    if (!colon || n >= sizeof(kind))
        abort();
    memcpy(kind, next, n);
    kind[n] = 0;
    value = strtol(colon + 1, NULL, 10);
    next = strchr(next, ',') ? strchr(next, ',') + 1 : "";
}

int64_t __absd_std_process_account_mode(void)
{
    fprintf(log_file, "account\n");
    return account;
}

int64_t __absd_std_process_construction_begin(void)
{
    fprintf(log_file, "begin\n");
    return 0;
}

int64_t __absd_std_process_construction_finish(void)
{
    fprintf(log_file, "finish\n");
    return !strcmp(kind, "finish") ? -value : 0;
}

/* Crash-record INHERIT (#231): logged; the script's answer. */
int64_t __absd_std_process_crash_record_inherit_next_child(void)
{
    fprintf(log_file, "inherit\n");
    return inherit;
}

int64_t __absd_std_process_spawn_image(const struct absd_raw_spawn *r, uint64_t (*out)[5])
{
    take();
    fprintf(log_file, "spawn %.*s argc=%zu", (int)r->path_length, (const char *)r->path, r->argc);
    for (size_t i = 0; i < r->argc; ++i)
        fprintf(log_file, " [%.*s]", (int)r->args[i][1], (const char *)r->args[i][0]);
    fprintf(log_file, " envc=%zu", r->envc);
    for (size_t i = 0; i < r->envc; ++i)
        fprintf(log_file, " {%.*s}", (int)r->env[i][1], (const char *)r->env[i][0]);
    fprintf(log_file, " stdin=%u stdout=%u stderr=%u\n", r->stdio[0], r->stdio[1], r->stdio[2]);
    if (!strcmp(kind, "refuse"))
        return -value;
    memset(*out, 0, sizeof(*out));
    (*out)[0] = token;
    return 0;
}

int64_t __absd_std_process_failed_start(uint64_t (*out)[2])
{
    fprintf(log_file, "failed_start\n");
    (*out)[0] = 0;
    (*out)[1] = 0;
    return 0;
}

int64_t __absd_std_process_failed_start_end(uint64_t t)
{
    (void)t;
    abort();
}

int64_t __absd_std_process_failed_start_reap(uint64_t t, uint64_t (*out)[4])
{
    (void)t, (void)out;
    abort();
}

int64_t __absd_std_process_end_intent(uint64_t t)
{
    fprintf(log_file, "end_intent\n");
    return t == token ? 0 : -22;
}

int64_t __absd_std_process_wait_outcome(uint64_t t, uint64_t nonblocking, int64_t *v, uint64_t (*out)[4])
{
    fprintf(log_file, "wait\n");
    if (t != token || nonblocking != 1)
        abort();
    if (!strcmp(kind, "wait"))
        return -value;
    memset(*out, 0, sizeof(*out));
    (*out)[0] = !strcmp(kind, "fault") ? 2 : !strcmp(kind, "kill") ? 3 : 1;
    (*out)[1] = (uint64_t)value;
    if (!strcmp(kind, "finish"))
        (*out)[1] = 0;
    *v = 0;
    return 1;
}

ptrdiff_t __absd_std_handle_read(uint64_t h, unsigned char *b, size_t n, uint64_t timeout)
{
    (void)h, (void)b, (void)n, (void)timeout;
    abort();
}

int64_t __absd_std_handle_close(uint64_t h)
{
    (void)h;
    abort();
}

uint64_t __absd_std_ticks(void)
{
    static uint64_t ticks;
    return ++ticks;
}
