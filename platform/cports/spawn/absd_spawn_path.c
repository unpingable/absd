/* The PATH search for argv-exec callers of the spawn unit (absd_spawn.h).
   It holds no custody state and makes no runtime call. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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
