/* The helpers' contract (absd_spawn.h): the PATH search over a real
   directory tree (absd_spawn_path.c), and the request check at each bound,
   the environment-key rule and the refusal text (absd_spawn.c, which every
   variant shares). Run from a fresh directory the runner creates; one
   scenario per process, because the search reads PATH and the check reads
   environ. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include "../absd_spawn.h"

extern char **environ;
static const char *scenario;

static int is(const char *s)
{
    return !strcmp(scenario, s);
}

static void write_file(const char *path, const char *contents)
{
    FILE *f = fopen(path, "w");
    assert(f && fputs(contents, f) >= 0 && fclose(f) == 0);
}

/* d1/tool is a directory, d2/tool a regular file, d3/tool a regular file,
   rel/tool a regular file, ./tool a regular file. */
static void tree(void)
{
    assert(!mkdir("d1", 0755) && !mkdir("d1/tool", 0755) && !mkdir("d2", 0755) && !mkdir("d3", 0755) &&
           !mkdir("rel", 0755));
    write_file("d2/tool", "");
    write_file("d3/tool", "");
    write_file("rel/tool", "");
    write_file("tool", "");
}

static void found(const char *name, const char *want)
{
    char out[256];
    memset(out, 'x', sizeof(out));
    int e = absd_spawn_search(name, out, sizeof(out));
    if (e || strcmp(out, want)) {
        fprintf(stderr, "search %s: %d %s, want %s\n", name, e, e ? "" : out, want);
        exit(1);
    }
}

static void missing(const char *name, int want)
{
    char out[256];
    int e = absd_spawn_search(name, out, sizeof(out));
    if (e != want) {
        fprintf(stderr, "search %s: %d, want %d\n", name, e, want);
        exit(1);
    }
}

static void resolved(const char *name, const char *path, int script, int error)
{
    struct absd_spawn_program program = {.script = 1};
    int got = absd_spawn_resolve(name, &program);
    assert(got == error);
    assert(program.script == script);
    if (!error)
        assert(strcmp(program.path, path) == 0);
}

static char *env_buf[40];

/* environ of n entries, each of length len (n >= 1: "E0=xxx", ...). */
static void set_environ(size_t n, size_t len)
{
    for (size_t i = 0; i < n; ++i) {
        char *e = malloc(len + 1);
        assert(e && len >= 4);
        snprintf(e, len + 1, "E%zu=", i);
        size_t at = strlen(e);
        memset(e + at, 'v', len - at);
        e[len] = 0;
        env_buf[i] = e;
    }
    env_buf[n] = NULL;
    environ = env_buf;
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    scenario = argv[1];
    if (is("search-order")) {
        tree();
        /* A directory named tool is skipped; the first regular file wins. */
        setenv("PATH", "d1:d2:d3", 1);
        found("tool", "d2/tool");
    } else if (is("search-empty-element")) {
        tree();
        setenv("PATH", "d1::d3", 1);
        found("tool", "./tool");
        setenv("PATH", "d1:", 1);
        found("tool", "./tool");
        setenv("PATH", "", 1);
        found("tool", "./tool");
    } else if (is("search-relative-element")) {
        tree();
        setenv("PATH", "rel:d3", 1);
        found("tool", "rel/tool");
    } else if (is("search-unset")) {
        unsetenv("PATH");
        /* The default is /bin: whatever /bin holds on this host. */
        char out[256];
        int e = absd_spawn_search("sh", out, sizeof(out));
        struct stat st;
        int have = stat("/bin/sh", &st) == 0 && S_ISREG(st.st_mode);
        assert(have ? !e && !strcmp(out, "/bin/sh") : e == ENOENT);
        tree();
        missing("tool", ENOENT);
    } else if (is("search-slash")) {
        /* Containing '/': as given, with no stat. */
        setenv("PATH", "d1", 1);
        found("./nonexistent", "./nonexistent");
        found("a/b", "a/b");
        found("/abs/x", "/abs/x");
    } else if (is("search-missing")) {
        tree();
        setenv("PATH", "d1:d9", 1);
        missing("tool", ENOENT);
        missing("", ENOENT);
        missing(NULL, ENOENT);
    } else if (is("search-too-long")) {
        tree();
        setenv("PATH", "d1:d2", 1);
        char out[8];
        assert(absd_spawn_search("tool", out, sizeof(out)) == 0 && !strcmp(out, "d2/tool"));
        assert(absd_spawn_search("tool", out, 7) == ENAMETOOLONG);
        assert(absd_spawn_search("/abcdefgh", out, sizeof(out)) == ENAMETOOLONG);
        /* A too-long candidate does not hide a later match. */
        setenv("PATH", "rel/../d1/../rel:d2", 1);
        assert(absd_spawn_search("tool", out, sizeof(out)) == 0 && !strcmp(out, "d2/tool"));
    } else if (is("resolve-dash")) {
        assert(mkdir("-dir", 0755) == 0);
        write_file("-dir/script", "#!/bin/sh\n");
        resolved("-dir/script", "./-dir/script", 1, 0);
    } else if (is("resolve-header-limit")) {
        char header[130];
        memcpy(header, "#!/bin/sh", 9);
        memset(header + 9, ' ', 119);
        header[129] = '\0';
        header[127] = '\n';
        header[128] = 'x';
        write_file("./script", header);
        resolved("./script", "./script", 1, 0);
        header[127] = ' ';
        header[128] = '\n';
        write_file("./script", header);
        resolved("./script", NULL, 0, ENOEXEC);
        header[127] = '\0';
        write_file("./script", header);
        resolved("./script", "./script", 1, 0);
    } else if (is("resolve-absd-sh")) {
        write_file("./script", "#!/bin/absd-sh\n");
        resolved("./script", "./script", 1, 0);
    } else if (is("resolve-flags")) {
        write_file("./script", "#!/bin/sh -e\n");
        resolved("./script", NULL, 0, ENOEXEC);
        write_file("./script", "#!/bin/absd-sh\t-e\n");
        resolved("./script", NULL, 0, ENOEXEC);
    } else if (is("resolve-trim")) {
        write_file("./script", "#! \t/bin/sh\t \r\n");
        resolved("./script", "./script", 1, 0);
    } else if (is("resolve-nonregular")) {
        assert(mkdir("./dir", 0755) == 0);
        assert(mkfifo("./fifo", 0600) == 0);
        resolved("./dir", "./dir", 0, 0);
        resolved("./fifo", "./fifo", 0, 0);
    } else if (is("resolve-open-failure")) {
        write_file("./script", "#!/bin/sh\n");
        /* Exhaust the descriptor budget without relying on uid or modes. */
        struct rlimit limit;
        assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
        limit.rlim_cur = 0;
        assert(setrlimit(RLIMIT_NOFILE, &limit) == 0);
        resolved("./script", "./script", 0, 0);
    } else if (is("fits-argc")) {
        /* The bound counts the arguments after argv[0], which travels as
           the program name. */
        static const char *v[ABSD_SPAWN_MAX_ARGC + 2];
        v[0] = "/bin/x";
        for (size_t i = 1; i <= ABSD_SPAWN_MAX_ARGC + 1; ++i)
            v[i] = "a";
        set_environ(1, 8);
        assert(absd_spawn_fits("/bin/x", v, ABSD_SPAWN_MAX_ARGC + 1));
        assert(absd_spawn_check("/bin/x", v, ABSD_SPAWN_MAX_ARGC + 2) == E2BIG);
    } else if (is("fits-envc")) {
        static const char *v[] = {"x"};
        set_environ(ABSD_SPAWN_MAX_ENVC, 8);
        assert(absd_spawn_fits("/bin/x", v, 1));
        set_environ(ABSD_SPAWN_MAX_ENVC + 1, 8);
        assert(absd_spawn_check("/bin/x", v, 1) == E2BIG);
    } else if (is("fits-env-entry")) {
        static const char *v[] = {"x"};
        set_environ(1, ABSD_SPAWN_MAX_ENV_ENTRY);
        assert(absd_spawn_fits("/bin/x", v, 1));
        set_environ(1, ABSD_SPAWN_MAX_ENV_ENTRY + 1);
        assert(absd_spawn_check("/bin/x", v, 1) == E2BIG);
    } else if (is("fits-bytes")) {
        /* The record bound, exactly: fixed part, reserved roles, the longest
           cwd and the path as the name, then one argument filling the rest;
           argv[0] is not counted again. */
        set_environ(1, 10);
        const char *path = "/bin/x";
        size_t fixed = 8 + 2 + 2 * ABSD_SPAWN_ROLE_RESERVE + 2 + 2 + 2 + ABSD_SPAWN_MAX_CWD + 2 + strlen(path) +
                       (2 + 10);
        size_t room = ABSD_SPAWN_MAX_RECORD - fixed - 2;
        char *big = malloc(room + 2);
        memset(big, 'a', room + 1);
        big[room] = 0;
        const char *v[] = {path, big};
        assert(absd_spawn_fits(path, v, 2));
        big[room] = 'a';
        big[room + 1] = 0;
        assert(absd_spawn_check(path, v, 2) == E2BIG);
        free(big);
    } else if (is("fits-invalid")) {
        static const char *v[] = {"x", NULL};
        set_environ(1, 8);
        assert(absd_spawn_check(NULL, v, 1) == EINVAL);
        assert(absd_spawn_check("/bin/x", NULL, 1) == EINVAL);
        assert(absd_spawn_check("/bin/x", v, 2) == EINVAL);
        assert(absd_spawn_check("/bin/x", v, 0) == EINVAL);
    } else if (is("check-name")) {
        /* parse_startup bounds the program name, the path, at MAX_CWD bytes
           on its own (Codex review, fbf5ba74): 1024 fits, 1025 does not,
           whatever the record's total. */
        static char name[ABSD_SPAWN_MAX_NAME + 2];
        name[0] = '/';
        memset(name + 1, 'a', ABSD_SPAWN_MAX_NAME);
        set_environ(1, 8);
        name[ABSD_SPAWN_MAX_NAME] = 0;
        const char *fits_v[] = {name};
        assert(strlen(name) == ABSD_SPAWN_MAX_NAME && absd_spawn_check(name, fits_v, 1) == 0);
        name[ABSD_SPAWN_MAX_NAME] = 'a';
        assert(strlen(name) == ABSD_SPAWN_MAX_NAME + 1 && absd_spawn_check(name, fits_v, 1) == ENAMETOOLONG);
    } else if (is("check-env")) {
        /* parse_startup's rule: every key non-empty and unique. */
        static const char *v[] = {"/bin/x"};
        static char *keyless[] = {"A=1", "NOEQUALS", NULL};
        static char *emptykey[] = {"=1", NULL};
        static char *dup[] = {"A=1", "B=2", "A=3", NULL};
        static char *prefix[] = {"A=1", "AB=2", "A_=3", NULL};
        environ = keyless;
        assert(absd_spawn_check("/bin/x", v, 1) == EINVAL);
        environ = emptykey;
        assert(absd_spawn_check("/bin/x", v, 1) == EINVAL);
        environ = dup;
        assert(absd_spawn_check("/bin/x", v, 1) == EINVAL);
        environ = prefix;
        assert(absd_spawn_check("/bin/x", v, 1) == 0);
    } else if (is("reason")) {
        struct absd_spawn_result r = {.error_number = E2BIG, .native_error = ABSD_SPAWN_RT_TOO_LARGE};
        assert(!strcmp(absd_spawn_reason(&r), "argument list or environment too large to spawn"));
        r = (struct absd_spawn_result){.error_number = EACCES, .native_error = ABSD_SPAWN_RT_NOT_A_FILE};
        assert(!strcmp(absd_spawn_reason(&r), "not a regular file"));
        r = (struct absd_spawn_result){.error_number = ENOENT, .native_error = -2};
        assert(!strcmp(absd_spawn_reason(&r), strerror(ENOENT)));
        r = (struct absd_spawn_result){.cleanup_error = EIO};
        assert(!strcmp(absd_spawn_reason(&r), strerror(EIO)));
        r = (struct absd_spawn_result){.error_number = ENOTSUP, .unaccounted = 1};
        assert(!strcmp(absd_spawn_reason(&r),
                       "process accounting is not enabled (accounted FSD profile required); "
                       "run the command directly from the session shell"));
    } else {
        fprintf(stderr, "unknown scenario %s\n", scenario);
        return 2;
    }
    printf("%s PASS\n", scenario);
    return 0;
}
