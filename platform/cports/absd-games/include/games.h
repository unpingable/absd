#ifndef ABSD_GAMES_H
#define ABSD_GAMES_H

#include <stdint.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <err.h>

static inline void
games_seed(void)
{
    unsigned int seed;
    const char *value = getenv("ABSD_GAMES_SEED");

    if (value != NULL) {
        char *end;
        unsigned long parsed;

        errno = 0;
        parsed = strtoul(value, &end, 10);
        if (*value < '0' || *value > '9' || *end != '\0' ||
            errno == ERANGE || parsed > UINT32_MAX)
            errx(1, "invalid ABSD_GAMES_SEED");
        seed = parsed;
    } else if (getentropy(&seed, sizeof seed) != 0) {
        err(1, "getentropy");
    }
    srandom(seed);
}

#endif
