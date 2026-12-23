#ifndef ABSD_GAMES_ERR_H
#define ABSD_GAMES_ERR_H

#ifdef ABSD_GAMES_TARGET
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

static _Noreturn void
games_verr(int status, int error, const char *format, va_list args)
{
    vfprintf(stderr, format, args);
    if (error)
        fprintf(stderr, ": %s", strerror(error));
    fputc('\n', stderr);
    exit(status);
}

static _Noreturn void
err(int status, const char *format, ...)
{
    int error = errno;
    va_list args;

    va_start(args, format);
    games_verr(status, error, format, args);
}

static _Noreturn void
errx(int status, const char *format, ...)
{
    va_list args;

    va_start(args, format);
    games_verr(status, 0, format, args);
}
static inline void
warnx(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fputc('\n', stderr);
}
#else
#include_next <err.h>
#endif

#endif
