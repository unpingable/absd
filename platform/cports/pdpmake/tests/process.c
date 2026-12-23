#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "absd/runtime.h"
#include "../pd_process.h"
/* The mocks return the runtime's own numbers, literally (Linux-numbered),
   never a host errno macro: a mock that shares the caller's macro agrees
   with it by construction (ABI audit 2026-11-17, mismatch 1). */

extern char **environ;
static const uint64_t token = (1ull << 63) | 9;
static const char *scenario;
static unsigned begun, finished, spawned, waited, intents, reaped, closed, reads, inherits;
static size_t produced;
static unsigned eof_seen, eof_polls;
static int evaluation, ignored;

static int is(const char *s)
{
    return strcmp(scenario, s) == 0;
}

int64_t __absd_std_process_account_mode(void)
{
    return is("account0") ? 0 : is("closing") ? -108 : 1;
}

int64_t __absd_std_process_construction_begin(void)
{
    ++begun;
    return is("begin-refusal") ? -1 : 0;
}

int64_t __absd_std_process_construction_finish(void)
{
    ++finished;
    assert(spawned == 1);
    return is("finish-refusal") ? -13 : 0;
}

/* Every recipe and evaluation asks for crash-record INHERIT (#231), once,
   inside the scope, before its spawn. */
int64_t __absd_std_process_crash_record_inherit_next_child(void)
{
    assert(begun == 1 && spawned == 0 && finished == 0);
    ++inherits;
    return 1;
}

int64_t __absd_std_process_failed_start(uint64_t (*out)[2])
{
    assert(finished == 1);
    (*out)[0] = token;
    (*out)[1] = 73;
    return 1;
}

int64_t __absd_std_process_failed_start_end(uint64_t t)
{
    assert(t == token);
    ++intents;
    return is("failed-intent") ? -1 : 0;
}

int64_t __absd_std_process_failed_start_reap(uint64_t t, uint64_t (*out)[4])
{
    assert(t == token && intents == 1);
    ++waited;
    if (is("failed-wait"))
        return -5;
    if (waited == 1)
        return 0;
    assert(!reaped++);
    (*out)[0] = 1;
    (*out)[1] = 0;
    return 1;
}

static void string_is(const size_t pair[2], const char *s)
{
    assert(pair[1] == strlen(s));
    assert(memcmp((const void *)pair[0], s, pair[1]) == 0);
}

int64_t __absd_std_process_spawn_image(const struct absd_raw_spawn *r, uint64_t (*out)[5])
{
    ++spawned;
    assert(begun == 1 && finished == 0 && inherits == 1);
    assert(r->path_length == strlen("/bin/chosen shell"));
    assert(memcmp(r->path, "/bin/chosen shell", r->path_length) == 0);
    assert(r->cwd_length == 0);
    assert(r->stdio[0] == ABSD_STDIO_INHERIT && r->stdio[2] == ABSD_STDIO_INHERIT);
    assert(r->stdio[1] == (evaluation ? ABSD_STDIO_PIPE : ABSD_STDIO_INHERIT));
    size_t n = 0;
    while (environ[n]) {
        assert(n < r->envc);
        string_is(r->env[n], environ[n]);
        ++n;
    }
    assert(n == r->envc);
    /* argv[0] is the path, delivered by the runtime as the name: the
       arguments start after it. */
    size_t a = 0;
    if (!evaluation && !ignored)
        string_is(r->args[a++], "-e");
    string_is(r->args[a++], "-c");
    string_is(r->args[a++], "printf 'a b'; literal $X");
    string_is(r->args[a++], "pdpmake");
    assert(a == r->argc);
    if (is("start-refusal") || is("failed-intent") || is("failed-wait"))
        return -8;
    memset(*out, 0, sizeof(*out));
    (*out)[0] = token;
    (*out)[1] = 73;
    (*out)[3] = evaluation ? 42 : 0;
    return 0;
}

int64_t __absd_std_process_wait_outcome(uint64_t t, uint64_t nonblocking,
                                       int64_t *value, uint64_t (*out)[4])
{
    assert(t == token && nonblocking == 1 && !reaped);
    ++waited;
    if (is("wait-refusal"))
        return -5;
    if (is("unexpected-outcome"))
        return 2;
    if (is("finish-refusal") || is("read-error") || is("nul"))
        assert(intents == 1);
    if (evaluation && !intents && !is("exit-before-eof") && !is("no-eof") &&
        !is("empty") &&
        produced < (is("limit") ? 65536u : is("over-limit") ? 65537u : 16384u))
        return 0;
    if (is("eof-before-exit") && (!eof_seen || ++eof_polls < 3))
        return 0;
    memset(*out, 0, sizeof(*out));
    (*out)[0] = is("fault") ? 2 : is("killed") ? 3 : 1;
    (*out)[1] = is("exit7") ? 7 : is("fault") ? 14 : is("killed") ? 9 : 0;
    *value = 0;
    ++reaped;
    return 1;
}

int64_t __absd_std_process_end_intent(uint64_t t)
{
    assert(t == token && !reaped);
    ++intents;
    return 0;
}

ptrdiff_t __absd_std_handle_read(uint64_t h, unsigned char *b, size_t n, uint64_t timeout)
{
    assert(h == 42 && timeout == 1 && n <= 256);
    ++reads;
    if (is("read-error"))
        return -5;
    if (is("nul")) {
        b[0] = 0;
        return 1;
    }
    if (is("no-eof"))
        return ABSD_RUNTIME_TIMEOUT;
    size_t total = is("empty") ? 0 : is("limit") ? 65536 : is("over-limit") ? 65537 : 16384;
    if (produced == total) {
        eof_seen = 1;
        return 0;
    }
    if (reads % 3 == 0)
        return ABSD_RUNTIME_TIMEOUT;
    size_t amount = total - produced;
    if (amount > n)
        amount = n;
    memset(b, 'x', amount);
    produced += amount;
    return (ptrdiff_t)amount;
}

int64_t __absd_std_handle_close(uint64_t h)
{
    assert(h == 42);
    assert(!closed || is("close-error"));
    ++closed;
    return is("close-error") ? -9 : 0;
}

uint64_t __absd_std_ticks(void)
{
    static uint64_t ticks;
    return ++ticks;
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    scenario = argv[1];
    evaluation = is("capture") || is("eof-before-exit") || is("exit-before-eof") ||
        is("limit") || is("over-limit") || is("nul") || is("read-error") ||
        is("close-error") || is("empty") || is("no-eof");
    ignored = is("ignored");
    assert(setenv("PD_PROCESS_MOCK_CURRENT", "changed after process start", 1) == 0);
    struct pd_process_request q = {
        evaluation ? PD_EVALUATION : PD_RECIPE,
        "/bin/chosen shell",
        "printf 'a b'; literal $X",
        ignored
    };
    struct pd_process_result r = pd_process_execute(&q);
    if (is("account0") || is("closing")) {
        /* The runtime's -108 has no errno by name here: EIO. */
        assert(r.error_number == (is("account0") ? ENOTSUP : EIO));
        assert(r.unaccounted == is("account0"));
        assert(!begun && !spawned && !finished);
        assert(!strcmp(r.reason, is("account0") ? "process accounting is not enabled "
                       "(accounted FSD profile required); "
                       "run the command directly from the session shell" : strerror(EIO)));
    } else if (is("begin-refusal")) {
        assert(r.error_number == EPERM && begun == 1 && !spawned && !finished);
    } else {
        assert(begun == 1 && spawned == 1 && finished == 1);
        int startup = is("start-refusal") || is("failed-intent") || is("failed-wait");
        int error = startup ? ENOEXEC :
            is("finish-refusal") ? EACCES :
            is("wait-refusal") || is("read-error") ? EIO :
            is("nul") ? EILSEQ :
            is("over-limit") ? EOVERFLOW :
            is("close-error") ? EBADF :
            is("no-eof") ? ETIMEDOUT :
            is("unexpected-outcome") ? EIO : 0;
        assert(r.error_number == error);
        if (error) {
            assert(r.state == PD_RUNTIME_ERROR);
            assert(!r.output);
            if (startup || is("finish-refusal") || is("read-error") || is("nul") ||
                is("over-limit"))
                assert(intents == 1);
            if (is("failed-intent") || is("failed-wait") || is("wait-refusal") ||
                is("unexpected-outcome") || is("close-error")) {
                assert(r.cleanup_pending && r.cleanup_error);
                if (!is("close-error"))
                    assert(r.child == token);
            } else
                assert(!r.cleanup_pending && reaped == 1);
            unsigned prior = spawned;
            struct pd_process_result second = pd_process_execute(&q);
            assert(second.error_number == EBUSY && second.cleanup_pending && spawned == prior);
        } else {
            assert(r.state == (is("fault") ? PD_FAULTED : is("killed") ? PD_KILLED : PD_EXITED));
            assert(r.detail == (is("exit7") ? 7u : is("fault") ? 14u : is("killed") ? 9u : 0u));
            assert(reaped == 1 && !intents && !r.cleanup_pending);
            if (evaluation) {
                assert(r.output_length == (is("empty") ? 0u : is("limit") ? 65536u : 16384u));
                assert(r.output[r.output_length] == 0 && closed == 1);
                for (size_t i = 0; i < r.output_length; ++i)
                    assert(r.output[i] == 'x');
            }
            free(r.output);
        }
    }
    printf("%s PASS\n", scenario);
    return 0;
}
