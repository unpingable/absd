/* Temporary directory creation through the existing ABSD namespace hook. */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "posix_names.h"

int getentropy(void *, size_t);

#ifdef ABSD_HOST_TEST
int POSIX_FN(mkdir)(const char *, mode_t);
#endif

char *POSIX_FN(mkdtemp)(char *template) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
    enum { suffix_length = 6, attempts = 128 };
    size_t length = strlen(template);
    if (length < suffix_length || memcmp(template + length - suffix_length, "XXXXXX", suffix_length) != 0) {
        errno = EINVAL;
        return NULL;
    }

    char *suffix = template + length - suffix_length;
    for (unsigned attempt = 0; attempt < attempts; ++attempt) {
        unsigned char bytes[suffix_length];
        if (getentropy(bytes, sizeof(bytes)) < 0)
            break;
        for (size_t index = 0; index < sizeof(bytes); ++index)
            suffix[index] = alphabet[bytes[index] & 63];
        if (POSIX_FN(mkdir)(template, 0700) == 0)
            return template;
        if (errno != EEXIST)
            break;
    }
    memcpy(suffix, "XXXXXX", suffix_length);
    return NULL;
}
