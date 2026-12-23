/* The PATH search for argv-exec callers of the spawn unit (absd_spawn.h).
   It holds no custody state and makes no runtime call. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "absd_spawn.h"

static int copy(const char *s, size_t n, char *out, size_t out_size)
{
    if (n >= out_size)
        return ENAMETOOLONG;
    memcpy(out, s, n);
    out[n] = 0;
    return 0;
}

int absd_spawn_search(const char *name, char *out, size_t out_size)
{
    if (!name || !*name)
        return ENOENT;
    size_t n = strlen(name);
    if (strchr(name, '/'))
        return copy(name, n, out, out_size);
    const char *path = getenv("PATH");
    if (!path)
        path = "/bin";
    int too_long = 0;
    for (const char *p = path;; ++p) {
        const char *end = strchr(p, ':');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        const char *dir = len ? p : ".";
        size_t dlen = len ? len : 1;
        if (dlen + 1 + n >= out_size)
            too_long = 1;
        else {
            memcpy(out, dir, dlen);
            out[dlen] = '/';
            memcpy(out + dlen + 1, name, n + 1);
            struct stat st;
            if (stat(out, &st) == 0 && S_ISREG(st.st_mode))
                return 0;
        }
        if (!end)
            break;
        p = end;
    }
    if (out_size)
        out[0] = 0;
    return too_long ? ENAMETOOLONG : ENOENT;
}

int absd_spawn_resolve(const char *name, struct absd_spawn_program *program)
{
    char *path = program->path;
    program->script = 0;
    int error = absd_spawn_search(name, path, sizeof(program->path));
    if (error)
        return error;
    if (strlen(path) > ABSD_SPAWN_MAX_NAME)
        return ENAMETOOLONG;
    struct stat st;
    if (stat(path, &st) < 0 || !S_ISREG(st.st_mode))
        return 0;
    int flags = O_RDONLY;
#ifdef ABSD_SPAWN_HOST_REFERENCE
    /* A host file can be replaced by a FIFO between stat and open. */
    flags |= O_NONBLOCK;
#endif
    int fd = open(path, flags);
    if (fd < 0)
        return 0;
    char header[128];
    ssize_t length = fstat(fd, &st) == 0 && S_ISREG(st.st_mode)
        ? read(fd, header, sizeof(header)) : 0;
    close(fd);
    if (length < 2 || memcmp(header, "#!", 2))
        return 0;
    const char *start = header + 2;
    const char *end = memchr(start, '\n', length - 2);
    if (!end) {
        if (length == (ssize_t)sizeof(header))
            return ENOEXEC;
        end = header + length;
    }
    while (start < end && (*start == ' ' || *start == '\t'))
        ++start;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
        --end;
    size_t interpreter = (size_t)(end - start);
    if (!((interpreter == sizeof("/bin/sh") - 1 && !memcmp(start, "/bin/sh", interpreter)) ||
          (interpreter == sizeof("/bin/absd-sh") - 1 && !memcmp(start, "/bin/absd-sh", interpreter))))
        return ENOEXEC;
    /* A script operand beginning with '-' would be parsed as a sh option. */
    if (path[0] == '-') {
        memmove(path + 2, path, strlen(path) + 1);
        memcpy(path, "./", 2);
    }
    program->script = 1;
    return 0;
}

const char *absd_spawn_resolve_reason(int error)
{
    switch (error) {
    case ENOENT:
        return "not found";
    case ENOEXEC:
        return "unsupported shebang; use #!/bin/sh or #!/bin/absd-sh without flags";
    default:
        return strerror(error);
    }
}

static void script_argv(const struct absd_spawn_program *program,
                        const char *const *argv, size_t argc, const char **out)
{
    out[0] = "/bin/sh";
    out[1] = program->path;
    memcpy(out + 2, argv + 1, (argc - 1) * sizeof(*out));
}

int absd_spawn_program_check(const struct absd_spawn_program *program,
                            const char *const *argv, size_t argc)
{
    if (!program->script)
        return absd_spawn_check(program->path, argv, argc);
    if (!argv || !argc)
        return EINVAL;
    if (argc > ABSD_SPAWN_MAX_ARGC)
        return E2BIG;
    const char *shell_args[ABSD_SPAWN_MAX_ARGC + 1];
    script_argv(program, argv, argc, shell_args);
    return absd_spawn_check(shell_args[0], shell_args, argc + 1);
}

struct absd_spawn_result absd_spawn_program_run(const struct absd_spawn_program *program,
                                                struct absd_spawn_request q)
{
    if (!program->script)
        return absd_spawn_run(&q);
    if (!q.path || strcmp(q.path, program->path) || !q.argv || !q.argc ||
        !q.argv[0] || strcmp(q.argv[0], q.path))
        return (struct absd_spawn_result){.error_number = EINVAL};
    if (q.argc > ABSD_SPAWN_MAX_ARGC)
        return (struct absd_spawn_result){.error_number = E2BIG};
    const char *shell_args[ABSD_SPAWN_MAX_ARGC + 1];
    script_argv(program, q.argv, q.argc, shell_args);
    q.path = shell_args[0];
    q.argv = shell_args;
    ++q.argc;
    return absd_spawn_run(&q);
}
