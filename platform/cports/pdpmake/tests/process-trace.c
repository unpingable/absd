/* Trace oracle for make's process adapter (SPAWN-UNIT-DESIGN P2).
   Every runtime ABI call is written as one line with all of its arguments
   (strings as hex) and its result, followed by every field of the result of
   two consecutive pd_process_execute calls. The expected trace is recorded
   from the adapter before any refactor; a refactor must reproduce it byte for
   byte. Scenario behaviour applies to the first call only: the second call
   always uses a valid request and an ordinary runtime, so it shows whether the
   first call poisoned the adapter. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "absd/runtime.h"
#include "../pd_process.h"

extern char **environ;
static const uint64_t token = (1ull << 63) | 9;
static const char *scenario;
static unsigned call;
static unsigned spawned, finished, intents, waited, reads;
static size_t produced;
static int evaluation, eof_seen;
static unsigned eof_polls;

static int is(const char *s)
{
    return call == 1 && strcmp(scenario, s) == 0;
}

static void hex(const void *p, size_t n)
{
    const unsigned char *b = p;
    if (!n) {
        fputs("-", stdout);
        return;
    }
    for (size_t i = 0; i < n; ++i)
        printf("%02x", b[i]);
}

static void pairs(const char *what, const size_t (*v)[2], size_t n)
{
    printf(" %s=%zu", what, n);
    for (size_t i = 0; i < n; ++i) {
        fputs(i ? "," : "[", stdout);
        hex((const void *)v[i][0], v[i][1]);
    }
    fputs(n ? "]" : "", stdout);
}

static void bytes_rle(const char *p, size_t n)
{
    /* Full output bytes, run-length encoded as hex*count. */
    if (!n) {
        fputs("-", stdout);
        return;
    }
    for (size_t i = 0; i < n;) {
        size_t j = i;
        while (j < n && p[j] == p[i])
            ++j;
        printf("%s%02x*%zu", i ? "," : "", (unsigned char)p[i], j - i);
        i = j;
    }
}

static int64_t ret(int64_t v)
{
    printf(" -> %lld\n", (long long)v);
    return v;
}

int64_t __absd_std_process_account_mode(void)
{
    printf("account_mode");
    return ret(is("account0") ? 0 : is("account2") ? 2 : is("closing") ? -108 : 1);
}

int64_t __absd_std_process_construction_begin(void)
{
    printf("construction_begin");
    return ret(is("begin-refusal") ? -1 : 0);
}

int64_t __absd_std_process_construction_finish(void)
{
    ++finished;
    printf("construction_finish");
    return ret(is("finish-refusal") || is("intent-timeout") || is("failed-start-negative-finish") ||
               is("failed-start-zero-finish") ? -13 : 0);
}

int64_t __absd_std_process_failed_start(uint64_t (*out)[2])
{
    printf("failed_start");
    if (is("failed-start-zero") || is("failed-start-zero-finish")) {
        (*out)[0] = 0;
        (*out)[1] = 0;
        printf(" out=[0,0]");
        return ret(0);
    }
    if (is("failed-start-negative") || is("failed-start-negative-finish")) {
        printf(" out=untouched");
        return ret(-5);
    }
    (*out)[0] = token;
    (*out)[1] = (uint64_t)-8;
    printf(" out=[%llu,%llu]", (unsigned long long)(*out)[0], (unsigned long long)(*out)[1]);
    return ret(1);
}

int64_t __absd_std_process_failed_start_end(uint64_t t)
{
    ++intents;
    printf("failed_start_end token=%llu", (unsigned long long)t);
    return ret(is("failed-intent") ? -1 : 0);
}

int64_t __absd_std_process_failed_start_reap(uint64_t t, uint64_t (*out)[4])
{
    ++waited;
    printf("failed_start_reap token=%llu", (unsigned long long)t);
    if (is("failed-wait"))
        return ret(-5);
    if (waited == 1 || is("failed-start-timeout"))
        return ret(0);
    (*out)[0] = 1;
    (*out)[1] = 0;
    (*out)[2] = 0;
    (*out)[3] = 0;
    printf(" record=[1,0,0,0]");
    return ret(1);
}

int64_t __absd_std_process_crash_record_inherit_next_child(void)
{
    printf("crash_record_inherit_next_child");
    return ret(1);
}

int64_t __absd_std_process_spawn_image(const struct absd_raw_spawn *r, uint64_t (*out)[5])
{
    ++spawned;
    printf("spawn_image path=");
    hex(r->path, r->path_length);
    pairs("args", r->args, r->argc);
    pairs("env", r->env, r->envc);
    printf(" cwd=");
    hex(r->cwd, r->cwd_length);
    printf(" stdio=[%u,%u,%u] handles=[%llu,%llu,%llu]", r->stdio[0], r->stdio[1], r->stdio[2],
           (unsigned long long)r->handles[0], (unsigned long long)r->handles[1],
           (unsigned long long)r->handles[2]);
    if (is("start-refusal") || is("failed-intent") || is("failed-wait") ||
        is("failed-start-timeout") || is("failed-start-zero") || is("failed-start-negative") ||
        is("failed-start-negative-finish") || is("failed-start-zero-finish"))
        return ret(-8);
    memset(*out, 0, sizeof(*out));
    (*out)[0] = is("bit63-clear") ? 9 : token;
    (*out)[1] = 73;
    (*out)[2] = is("ends2") ? 5 : 0;
    (*out)[3] = (evaluation && !is("eval-no-handle")) || is("recipe-output-handle") ? 42 : 0;
    (*out)[4] = is("ends4") ? 6 : 0;
    printf(" ends=[%llu,%llu,%llu,%llu,%llu]", (unsigned long long)(*out)[0],
           (unsigned long long)(*out)[1], (unsigned long long)(*out)[2],
           (unsigned long long)(*out)[3], (unsigned long long)(*out)[4]);
    return ret(0);
}

static size_t total(void)
{
    if (call != 1)
        return evaluation ? 300 : 0;
    return is("empty") ? 0 : is("limit") ? 65536 : is("over-limit") ? 65537 : 16384;
}

int64_t __absd_std_process_wait_outcome(uint64_t t, uint64_t nonblocking,
                                       int64_t *value, uint64_t (*out)[4])
{
    ++waited;
    printf("wait_outcome token=%llu nonblocking=%llu", (unsigned long long)t,
           (unsigned long long)nonblocking);
    if (is("wait-refusal") || is("eval-wait-refusal"))
        return ret(-5);
    if (is("unexpected-outcome"))
        return ret(2);
    if (is("intent-timeout"))
        return ret(0);
    if (evaluation && !intents && !is("exit-before-eof") && !is("no-eof") &&
        !is("empty") && produced < total())
        return ret(0);
    if (is("eof-before-exit") && (!eof_seen || ++eof_polls < 3))
        return ret(0);
    memset(*out, 0, sizeof(*out));
    (*out)[0] = is("reap-kind0") ? 0 : is("reap-kind4") ? 4 : is("fault") ? 2 : is("killed") ? 3 : 1;
    (*out)[1] = is("exit7") ? 7 : is("fault") ? 14 : is("killed") ? 9 : 0;
    (*out)[2] = is("fault") ? 0x1000 : 0;
    (*out)[3] = is("fault") ? 2 : 0;
    *value = 0;
    printf(" record=[%llu,%llu,%llu,%llu]", (unsigned long long)(*out)[0],
           (unsigned long long)(*out)[1], (unsigned long long)(*out)[2],
           (unsigned long long)(*out)[3]);
    return ret(1);
}

int64_t __absd_std_process_end_intent(uint64_t t)
{
    ++intents;
    printf("end_intent token=%llu", (unsigned long long)t);
    return ret(0);
}

ptrdiff_t __absd_std_handle_read(uint64_t h, unsigned char *b, size_t n, uint64_t timeout)
{
    ++reads;
    printf("handle_read handle=%llu length=%zu timeout=%llu", (unsigned long long)h, n,
           (unsigned long long)timeout);
    if (is("read-error"))
        return ret(-5);
    if (is("nul")) {
        b[0] = 0;
        printf(" bytes=00");
        return ret(1);
    }
    if (is("no-eof"))
        return ret(ABSD_RUNTIME_TIMEOUT);
    if (produced == total()) {
        eof_seen = 1;
        return ret(0);
    }
    if (reads % 3 == 0)
        return ret(ABSD_RUNTIME_TIMEOUT);
    size_t amount = total() - produced;
    if (amount > n)
        amount = n;
    /* Varying bytes, so truncation or reordering shows in the result. */
    for (size_t i = 0; i < amount; ++i)
        b[i] = (unsigned char)('a' + (produced + i) / 256 % 26);
    produced += amount;
    printf(" bytes=");
    bytes_rle((const char *)b, amount);
    return ret((ptrdiff_t)amount);
}

int64_t __absd_std_handle_close(uint64_t h)
{
    printf("handle_close handle=%llu", (unsigned long long)h);
    return ret(is("close-error") || is("eval-wait-refusal") ? -9 : 0);
}

uint64_t __absd_std_ticks(void)
{
    /* Unit steps, as the controls mock; coarse steps only where the scenario
       exists to reach the fixed bound, so those loops stay short. */
    static uint64_t ticks, calls;
    if (++calls > 100000) {
        /* A bound that never closes: fail now rather than trace forever. */
        printf("RUNAWAY\n");
        exit(3);
    }
    ticks += is("no-eof") || is("intent-timeout") || is("failed-start-timeout") ? 37 : 1;
    printf("ticks -> %llu\n", (unsigned long long)ticks);
    return ticks;
}

static void result(const struct pd_process_result *r)
{
    printf("RESULT %u state=%d error=%d detail=%llu output=%s length=%zu child=%llu "
           "cleanup_error=%d cleanup_pending=%d native=%lld cleanup_native=%lld unaccounted=%d reason=%s bytes=",
           call, (int)r->state, r->error_number, (unsigned long long)r->detail,
           r->output ? "set" : "null", r->output_length, (unsigned long long)r->child,
           r->cleanup_error, r->cleanup_pending, (long long)r->native_error,
           (long long)r->cleanup_native, r->unaccounted,
           r->reason ? r->reason : "-");
    if (r->output) {
        bytes_rle(r->output, r->output_length);
        printf(" terminator=%02x", (unsigned char)r->output[r->output_length]);
    } else
        fputs("-", stdout);
    putchar('\n');
}

static char *env_default[] = {"PATH=/bin", "HOME=/home/user", "X=literal value", "EMPTY=", NULL};
static char *env_empty[] = {NULL};
static char *env_dup[] = {"PATH=/bin", "X=first", "X=second", NULL};
static char env_many_text[33][16];
static char *env_many[34];

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: process-trace SCENARIO\n");
        return 2;
    }
    scenario = argv[1];
    environ = env_default;
    if (!strcmp(scenario, "env-empty"))
        environ = env_empty;
    else if (!strcmp(scenario, "env-dup"))
        environ = env_dup;
    else if (!strcmp(scenario, "env33")) {
        for (int i = 0; i < 33; ++i) {
            snprintf(env_many_text[i], sizeof(env_many_text[i]), "V%02d=%d", i, i);
            env_many[i] = env_many_text[i];
        }
        environ = env_many;
    }
    static const char *const evaluations[] = {
        "capture", "eof-before-exit", "exit-before-eof", "limit", "over-limit", "nul",
        "read-error", "close-error", "empty", "no-eof", "eval-no-handle", "eval-wait-refusal",
        NULL};
    for (size_t i = 0; evaluations[i]; ++i)
        evaluation |= !strcmp(scenario, evaluations[i]);
    int ignored = !strcmp(scenario, "ignored");
    static char long_command[4001];
    const char *command = "printf 'a b'; literal $X";
    if (!strcmp(scenario, "arg4000")) {
        memset(long_command, 'q', 4000);
        command = long_command;
    }
    const char *shell = "/bin/chosen shell";
    if (!strcmp(scenario, "einval-bare"))
        shell = "absd-sh";
    else if (!strcmp(scenario, "einval-relative"))
        shell = "bin/absd-sh";
    else if (!strcmp(scenario, "einval-command"))
        command = NULL;
    printf("SCENARIO %s\n", scenario);
    for (call = 1; call <= 2; ++call) {
        spawned = finished = intents = waited = reads = eof_polls = 0;
        produced = 0;
        eof_seen = 0;
        struct pd_process_request q = {
            evaluation ? PD_EVALUATION : PD_RECIPE,
            call == 1 ? shell : "/bin/chosen shell",
            call == 1 || command ? command : "true",
            ignored
        };
        printf("CALL %u\n", call);
        struct pd_process_result r = pd_process_execute(&q);
        result(&r);
        free(r.output);
    }
    return 0;
}
