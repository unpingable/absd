/* sys/resource.h, sys/time.h: refused (ADAPTER-DESIGN.md 2.8). */
#include <errno.h>
#include <sys/resource.h>
#include <sys/time.h>
#include "posix_names.h"

/* The kernel keeps no per-process CPU time; *ru untouched. */
int POSIX_FN(getrusage)(int who, struct rusage *ru) { (void)who; (void)ru; errno = ENOSYS; return -1; }
/* Only the file server's clock sets mtime. */
int POSIX_FN(utimes)(const char *path, const struct timeval times[2]) { (void)path; (void)times; errno = ENOSYS; return -1; }
