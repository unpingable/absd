/* V2 metadata test transport over the existing V1 mock. The explicit
   timestamp lets tests prove V2 consumption without using the host clock. */
#include <stdint.h>
#include "absd/runtime.h"
static uint64_t seconds;
static int64_t stat_error;
void mock_v2_mtime(uint64_t value) { seconds = value; }
void mock_v2_stat_error(int64_t error) { stat_error = error; }
static void expand(const struct absd_raw_attr *in, struct absd_raw_attr_v2 *out) {
    *out = (struct absd_raw_attr_v2){ in->kind, in->readonly, in->size,
        in->filesystem, in->serial, in->links, seconds };
}
int64_t __absd_std_fs_fstat_v2(uint64_t handle, struct absd_raw_attr_v2 *out) {
    struct absd_raw_attr base;
    int64_t rc = __absd_std_fs_fstat(handle, &base);
    if (rc == 0) expand(&base, out);
    return rc;
}
int64_t __absd_std_fs_stat_v2(const unsigned char *path, size_t length, struct absd_raw_attr_v2 *out) {
    if (stat_error) { int64_t error = stat_error; stat_error = 0; return error; }
    struct absd_raw_attr base;
    int64_t rc = __absd_std_fs_stat(path, length, &base);
    if (rc == 0) expand(&base, out);
    return rc;
}
